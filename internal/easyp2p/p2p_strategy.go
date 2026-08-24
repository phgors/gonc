package easyp2p

// 穿透策略：角色/路由/TTL/端口模式/重试节奏在此作为数据先行决策（纯函数），
// UDP/TCP 穿透函数只保留各自的打洞机制本体。

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// punchRoute 是一次穿透尝试的路由决策：走对端 LAN 还是 NAT。
type punchRoute struct {
	RemoteAddr string
	Reason     string
	InSameLAN  bool
	SameNAT    bool
	SimilarLAN bool
}

// choosePunchRoute 按地址相似度选择最佳目标地址（内网优先）。
func choosePunchRoute(info *P2PAddressInfo) punchRoute {
	sameNAT, similarLAN := CompareP2PAddresses(info)
	if sameNAT && similarLAN {
		return punchRoute{RemoteAddr: info.RemoteLAN, Reason: "same LAN", InSameLAN: true, SameNAT: sameNAT, SimilarLAN: similarLAN}
	}
	return punchRoute{RemoteAddr: info.RemoteNAT, Reason: "different network", SameNAT: sameNAT, SimilarLAN: similarLAN}
}

// punchPorts 是端口打洞模式：是否采用随机源/目的端口（生日攻击）。
type punchPorts struct {
	RandomSrc bool
	RandomDst bool
}

// planPunchPorts 由双方 NAT 类型与角色决定端口模式；同 LAN 直连不需要。
func planPunchPorts(localNATType, remoteNATType string, isClient, inSameLAN bool) punchPorts {
	if inSameLAN {
		return punchPorts{}
	}
	switch {
	case localNATType == "easy" && remoteNATType != "easy":
		return punchPorts{RandomDst: true}
	case localNATType != "easy" && remoteNATType == "easy":
		return punchPorts{RandomSrc: true}
	case localNATType == "easy" && remoteNATType == "easy":
		return punchPorts{}
	}
	if isClient {
		return punchPorts{RandomDst: true}
	}
	return punchPorts{RandomSrc: true}
}

// planPunchTTL 决定穿透探测包的 TTL：先发的一侧用短 TTL 探路，
// 多出口 IPv4 环境下 NAT 可能更远，加深到 10。
func planPunchTTL(isClient bool, network string, localPublicIPv4Count, shortTTL int) int {
	if !isClient {
		return 64
	}
	if shortTTL == DefaultPunchingShortTTL && strings.HasSuffix(network, "4") && localPublicIPv4Count > 1 {
		return 10
	}
	return shortTTL
}

// udpRPPTimeout 是随机源端口（生日攻击）打洞等待回复的窗口秒数。
const udpRPPTimeout = 7

// planUDPPingCount 决定 UDP 探测节奏：非 easy 对要等生日攻击的回复窗口。
func planUDPPingCount(inSameLAN bool, localNATType, remoteNATType string) int {
	if !inSameLAN && (localNATType != "easy" || remoteNATType != "easy") {
		return 4 + udpRPPTimeout*2
	}
	return 8
}

// tcpAttemptPlan 汇总一次 TCP 穿透尝试的全部策略数据。
type tcpAttemptPlan struct {
	Route                 punchRoute
	Ports                 punchPorts
	LANProbeEnabled       bool
	ActiveDialDelay       time.Duration
	UnsynchronizedSameLAN bool
	TimeoutMax            time.Duration
	PerConnTimeout        time.Duration
}

// planTCPAttempt 是 TCP 穿透的策略决策（纯函数）。
func planTCPAttempt(info *P2PAddressInfo, isClient bool, round int) tcpAttemptPlan {
	route := choosePunchRoute(info)
	return tcpAttemptPlan{
		Route:                 route,
		Ports:                 planPunchPorts(info.LocalNATType, info.RemoteNATType, isClient, route.InSameLAN),
		LANProbeEnabled:       shouldTryLANProbe(route.InSameLAN, round, info) || info.LANProbeOnly,
		ActiveDialDelay:       tcpActiveDialDelay(isClient, route.InSameLAN, info.LANProbeOnly),
		UnsynchronizedSameLAN: round == 0 && route.InSameLAN,
		TimeoutMax:            tcpTraversalTimeout(round, route.InSameLAN, info.LANProbeOnly),
		PerConnTimeout:        6 * time.Second,
	}
}

// udpAttemptPlan 汇总一次 UDP 穿透尝试的全部策略数据。
type udpAttemptPlan struct {
	Route     punchRoute
	Ports     punchPorts
	TTL       int
	PingCount int
	LANProbe  string // 非同 LAN 且首轮时向对端 LAN 地址探测的目标
	RelayMode bool   // 任一端走中继回退：TTL 还原、不做生日攻击
}

// planUDPAttempt 是 UDP 穿透的策略决策（纯函数）。
func planUDPAttempt(info *P2PAddressInfo, isClient bool, round, localPublicIPv4Count, shortTTL int) udpAttemptPlan {
	route := choosePunchRoute(info)
	plan := udpAttemptPlan{
		Route:     route,
		Ports:     planPunchPorts(info.LocalNATType, info.RemoteNATType, isClient, route.InSameLAN),
		TTL:       planPunchTTL(isClient, info.Network, localPublicIPv4Count, shortTTL),
		PingCount: planUDPPingCount(route.InSameLAN, info.LocalNATType, info.RemoteNATType),
		RelayMode: info.LocalNATType == "relay" || info.RemoteNATType == "relay",
	}
	if !route.InSameLAN && shouldTryLANProbe(route.InSameLAN, round, info) {
		plan.LANProbe = info.RemoteLAN
	}
	if plan.RelayMode {
		plan.TTL = 64
		plan.Ports = punchPorts{}
	}
	return plan
}

// syncPunchRound 是回合同步守卫的单一来源：round>0 时经信令同步两侧回合，
// 失败视为不可重试（信令不可用换候选也没用）。
func syncPunchRound(ctx context.Context, sessionUid string, sessCtx *P2PSessionContext, isClient bool, round int, logWriter io.Writer) error {
	if round <= 0 {
		return nil
	}
	if err := Mqtt_P2P_Round_Sync(ctx, sessionUid, sessCtx, isClient, round, 25*time.Second, logWriter); err != nil {
		return WrapUnRetryable(fmt.Errorf("failed to sync P2P round: %w", err))
	}
	return nil
}

// handOverConn 在把连接交还给调用方之前重查父上下文（收敛到一处的纪律）：
// 已取消则关闭连接并返回取消原因，避免上层取消后泄漏半开连接。
func handOverConn(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if cause := context.Cause(ctx); cause != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, cause
	}
	return conn, nil
}

// udpPunchState 显式化 UDP 穿透中跨 goroutine 共享的尝试状态：
// 写协程可能重建 socket，结果汇聚方读取当前连接与 forceRebind 标记，
// 全部经互斥锁访问，消除写方重建连接与读方读取的竞争。
type udpPunchState struct {
	mu          sync.Mutex
	uconn       net.PacketConn
	forceRebind bool
}

func (s *udpPunchState) conn() net.PacketConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.uconn
}

func (s *udpPunchState) setConn(c net.PacketConn) {
	s.mu.Lock()
	s.uconn = c
	s.mu.Unlock()
}

func (s *udpPunchState) requestForceRebind() {
	s.mu.Lock()
	s.forceRebind = true
	s.mu.Unlock()
}

func (s *udpPunchState) shouldForceRebind() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forceRebind
}
