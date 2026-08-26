package p2p

// Listen/Dial 门面：把打洞执行器、hello 会合与常驻接纳器收拢为仿 net 包
// 的两个角色动词——监听方（p2p.Listen → Listener.Accept）常驻等待并逐一
// 接纳对端，拨号方（p2p.Dial）主动发起会合与穿透。两侧返回前均已完成
// 安全协商，连接对象（Conn）内嵌 net.Conn 并携带对端标识（tid）元数据。
// 术语与裁决见 CONTEXT.md（监听/拨号）与 docs/adr/0014。
//
// # 派生算法（固定，不随配置变化）
//
// 会话密钥与 salt 只作输入，派生算法固定如下：
//
//   - 会合主题 id：SHA256(salt || MD5(会话密钥)) 前 16 位 hex
//     （deriveKeyForTopic）；前缀由 Options.WaitTopicPrefix 提供（调用方
//     决定，gonc 侧约定值 "nat-exchange-wait/"），等待主题与地址交换
//     主题均由它派生；
//   - 打洞载荷指纹：SHA256("gonc-p2p-payload" || MD5(会话密钥)) 前 8 字节
//     （deriveKeyForPayload），打洞包识别依据；
//   - 信令信道加密钥：SHA256("nc-p2p-tool" || salt || 会话密钥) 32 字节
//     （deriveKey），非密钥协商用途。
//
// 两侧使用相同（密钥, salt, 主题前缀）输入即得相同派生结果；不开放自定义派生函数。

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v3/p2p/secure"
)

// ErrMissingSessionKey 表示 Options.SessionKey 为空：会话密钥由调用方
// 决定，库不提供默认（密钥材料不属库的裁决面）。
var ErrMissingSessionKey = errors.New("p2p: session key is required")

// ErrMissingSalt 表示 Options.Salt 为空：会合 salt 由调用方决定，库不
// 提供默认。
var ErrMissingSalt = errors.New("p2p: salt is required")

// defaultMaxInFlight 默认并发接纳上限（宁少勿多，超限丢弃由呼叫端重试
// 兜底；裁决见 ADR 0013/0014）。
const defaultMaxInFlight = 16

// Options 门面配置（Listen 与 Dial 共用）。SessionKey 与 Salt 必填（库不
// 持默认值，缺失即 ErrMissingSessionKey/ErrMissingSalt）；其余字段零值
// 即可用：网络默认 tcp、套件/并发上限/日志各有默认（见各字段与
// TestOptionsDefaults），特殊场景逐项覆盖。
type Options struct {
	// Network 传输网络："tcp" 或 "udp"。空串取 "tcp"。
	Network string
	// SessionKey 会话密钥（必填）：双方共知的口令，兼作 PSK 与派生输入。
	// 库不提供默认——公开默认密钥意味着任何知道它的人都能加入会话，
	// 密钥归属调用方裁决（空串即 ErrMissingSessionKey）。
	SessionKey string
	// Salt 会合主题派生的 salt 输入（必填，非加密盐）。库不提供默认，
	// 由调用方决定（空串即 ErrMissingSalt）；派生算法固定并文档化
	// （见包文档），两侧须一致才能会合。
	Salt string
	// WaitTopicPrefix 会合（wait）主题前缀，原样拼在派生 id 之前；空串
	// 为无前缀。两侧须一致才会合（gonc 侧约定值 "nat-exchange-wait/"）。
	WaitTopicPrefix string
	// LocalBind 本地绑定地址（host:port，可空）。空串由执行器自选。
	LocalBind string
	// LocalIP 连信令 broker 的源地址（ip-only，可空）。
	LocalIP string
	// CipherSuite 密码套件意向："tls"（默认）、"ss" 或 "plain"；经会合
	// 载荷的控制段（cs=<suite>）送达等待侧，两侧协商同一套件。
	CipherSuite string
	// NegotiationCfg 协商配置快照（TLS/DTLS/KCP 等旋钮，tls/plain 套件
	// 消费其证书与构造期决策）。nil 取 secure.NewNegotiationConfig。
	NegotiationCfg *secure.NegotiationConfig
	// MaxInFlight 等待侧同时接纳的对端数上限。<=0 取 16。仅 Listen 消费。
	MaxInFlight int
	// Logger 诊断日志器：库经其 Writer() 输出带子系统标签（[P2P]/[MQTT]
	// 等）的日志行，Logger 自身的 prefix/flags 不参与——时间戳等行装饰
	// 请在 writer 层提供（termout 永不进库，ADR 0014）。nil 取静默默认
	// （io.Discard）。
	Logger *log.Logger
	// NewSignal 信令源工厂（信令 seam）：nil 时生产自建真 MQTT 会话；
	// 测试注入回环 hub 的 NewSession 即可进程内驱动全链。两侧各自按需
	// 调用（等待侧接纳器初次与断线重建，拨号侧每次拨号一次）。
	NewSignal func(ctx context.Context, logWriter io.Writer) (SignalingSession, error)
	// RelayDialer 中继拨号器（中继缝）：nil 表示无中继可用；非 nil 时
	// 每次建连拨一条中继通道，穿透失败经中继回退。见 relay_dialer.go。
	RelayDialer RelayDialer
	// RelayFallback 中继仅回退形态：先直连探测后中继探测两轮合并，
	// 直穿可用则不用中继（未用即关）；置 false 时探测全程走中继。
	// 仅 RelayDialer 非 nil 时有意义。
	RelayFallback bool

	// OnListenReady 监听就绪（接纳器建好会合信令会话、进入常驻等待）。
	// 仅 Listen 触发；nil 不触发。
	OnListenReady func()
	// OnAdmit 等待侧认领一个对端、接纳流水线开跑。仅 Listen 触发。
	OnAdmit func(tid string)
	// OnAdmitDone 等待侧一条接纳流水线收尾（err 为该对端建连结果）。
	// 仅 Listen 触发；nil 不触发。
	OnAdmitDone func(tid string, err error)
	// OnPeerConnected 一条连接协商完毕、即将交付（Listen 在 Accept
	// 交付前、Dial 在返回前触发）。nil 不触发。
	OnPeerConnected func(conn *Conn)
}

// normalized 校验必填输入（会话密钥与 salt，缺失即哨兵错误）并补齐零值
// 默认（网络、套件、并发上限、日志）。
func (opts Options) normalized() (Options, error) {
	if opts.SessionKey == "" {
		return opts, ErrMissingSessionKey
	}
	if opts.Salt == "" {
		return opts, ErrMissingSalt
	}
	if opts.Network == "" {
		opts.Network = "tcp"
	}
	if opts.CipherSuite == "" {
		opts.CipherSuite = "tls"
	}
	switch opts.CipherSuite {
	case "tls", "ss", "plain":
	default:
		return opts, errUnsupportedCipherSuite(opts.CipherSuite)
	}
	if opts.MaxInFlight <= 0 {
		opts.MaxInFlight = defaultMaxInFlight
	}
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	return opts, nil
}

// errUnsupportedCipherSuite 返回携不认识的密码套件意向的错误（拼错必须
// 报错而非静默落入默认套件）。
func errUnsupportedCipherSuite(suite string) error {
	return fmt.Errorf("p2p: unsupported cipher suite: %s", suite)
}

// Conn 协商完毕的 P2P 会话连接：内嵌 net.Conn（可直接读写），并携带
// 对端标识（tid）等元数据——tid 由会合阶段生成、随 salt 进连接对象，
// 供进度展示与日志关联使用，无需额外通道。
type Conn struct {
	net.Conn
	tid   string
	nconn *secure.NegotiatedConn
	info  *P2PConnInfo
}

// Tid 对端标识（会合阶段生成的随机 salt，剥离 hello 载荷控制段后的纯
// 标识）。监听侧与拨号侧同一条会话返回相同 tid。
func (c *Conn) Tid() string { return c.tid }

// ShortTid 取 tid 可读短形（前 6 字符）供日志与进度前缀使用。
func (c *Conn) ShortTid() string { return ShortTid(c.tid) }

// Negotiated 取协商层连接（IsUDP/AddOnClose 等宿主接线面）；与内嵌的
// net.Conn 同体。
func (c *Conn) Negotiated() *secure.NegotiatedConn { return c.nconn }

// Info 取建连元数据（对端地址、是否中继承载、实际网络协议与协商前
// 连接），供宿主的日志关联与状态上报。
func (c *Conn) Info() *P2PConnInfo { return c.info }

// cleanTid 从会合 tid（随机 salt + hello 载荷串）剥离载荷段，取纯随机
// 标识：截断到首个 ";"（控制段）或 "|"（应用段）之前——随机串本身由
// 字母数字构成，不含这两个分隔符。
func cleanTid(tid string) string {
	for i := 0; i < len(tid); i++ {
		if tid[i] == ';' || tid[i] == '|' {
			return tid[:i]
		}
	}
	return tid
}

// dialRendezvousTimeout 会合（SYN@/ACK@ 交换）的单轮超时。
const dialRendezvousTimeout = 15 * time.Second

// establish 在已知 salt 与信令会话上完成建连尾段：套件决策（等待侧从
// tid 携带的控制段读取对端意向）→ 打洞执行器 → 安全协商。
//
// 上游: Dial（拨号侧）· Listener 的 admitPeer（等待侧）
// 下游: Easy_P2P_MPWithOptions → secure.NegotiationIntent.ApplyTo →
//
//	secure.DoNegotiationContext
//
// 不变量: signal 归调用方所有（拨号侧随拨号关闭/等待侧为接纳器共享会话），
//
//	本函数不关闭；成功返回的连接已叠加密码层
func establish(ctx context.Context, opts Options, topicSalt string, saltCarriesPayload bool, signal SignalingSession) (*secure.NegotiatedConn, *P2PConnInfo, error) {
	cipherSuite := opts.CipherSuite
	if saltCarriesPayload {
		// 等待侧/拨号侧共用：tid 兼作 hello 载荷（控制段携带 cs 意图）。
		helloPayload := HelloPayloadFromString(topicSalt)
		if cs, ok := helloPayload.GetControlValue("cs"); ok {
			switch cs {
			case "ss", "tls", "plain":
				cipherSuite = cs
			default:
				return nil, nil, errUnsupportedCipherSuite(cs)
			}
		}
	}

	// 中继缝：拨一条中继通道交执行器消费；未承载最终连接时未用即关
	// （用则随连接生命周期，由协商层收拢关闭）。
	var relayConn *RelayPacketConn
	if opts.RelayDialer != nil {
		pc, derr := opts.RelayDialer.DialPacketConn(ctx)
		if derr != nil {
			return nil, nil, fmt.Errorf("p2p: relay dial: %w", derr)
		}
		relayConn = &RelayPacketConn{PacketConn: pc, FallbackMode: opts.RelayFallback}
	}

	connInfo, err := Easy_P2P_MPWithOptions(ctx, opts.Network, opts.SessionKey+topicSalt, EasyP2PMPOptions{
		Bind:      opts.LocalBind,
		LogWriter: opts.Logger.Writer(),
		Signal:    signal,
		RelayConn: relayConn,
	})
	if err != nil {
		if relayConn != nil {
			relayConn.Close()
		}
		return nil, nil, err
	}
	if !connInfo.RelayUsed && relayConn != nil {
		relayConn.Close()
	}
	nconn, err := negotiate(ctx, opts, connInfo, cipherSuite)
	if err != nil {
		return nil, nil, err
	}
	return nconn, connInfo, nil
}

// negotiate 按决策好的密码套件在穿透连接上叠加安全协商层：套件意图在此
// 组装、经 secure.NegotiationIntent.ApplyTo 落地（矩阵唯一来源在 secure
// 侧）。tls 走 PSK + 会话密钥派生的 ECDSA 证书（双端确定性派生互验），
// ss 走 ECDHE（密钥由信令交换派生），plain 沿用协商快照的构造期决策；
// UDP 承载恒叠 KCP。
//
// 上游: establish（建连尾段）
// 下游: secure.GenerateECDSACertificate · NegotiationIntent.ApplyTo ·
//
//	secure.DoNegotiationContext
//
// 不变量: 角色以执行器的 IsClient 决策为准（非 Listen/Dial 侧位）；
//
//	协商完成前连接不可用；协商快照逐会话拷贝、互不渗透
func negotiate(ctx context.Context, opts Options, connInfo *P2PConnInfo, cipherSuite string) (*secure.NegotiatedConn, error) {
	conn := connInfo.Conns[0]
	config := secure.NewNegotiationConfig()
	if opts.NegotiationCfg != nil {
		*config = *opts.NegotiationCfg
	}
	isUDP := false
	if conn.LocalAddr() != nil {
		isUDP = isUDPNetwork(conn.LocalAddr().Network())
	}

	var intent secure.NegotiationIntent
	intent.IsClient = connInfo.IsClient
	intent.IsUDP = isUDP
	switch cipherSuite {
	case "tls":
		if len(config.Certs) == 0 {
			cert, err := secure.GenerateECDSACertificate("", opts.SessionKey)
			if err != nil {
				return nil, err
			}
			config.Certs = []tls.Certificate{*cert}
		}
		intent.UseTLS = true
		intent.TLSLayer = "tls13"
		intent.KCP = isUDP
		intent.KeyType = "PSK"
		intent.Key = opts.SessionKey
	case "ss":
		intent.KCP = isUDP
		intent.KeyType = "ECDHE"
		intent.Key = string(connInfo.SharedKey[:])
	case "plain":
		// plain 沿用协商快照的构造期决策：TLS 开关与密钥材料以快照
		// 字段为准，KCP 取快照旗标。
		intent.UseTLS = strings.HasPrefix(config.SecureLayer, "tls")
		intent.KCP = config.KcpWithUDP
		intent.KeyType = config.KeyType
		intent.Key = config.Key
	default:
		return nil, errUnsupportedCipherSuite(cipherSuite)
	}
	if err := intent.ApplyTo(config); err != nil {
		return nil, err
	}

	return secure.DoNegotiationContext(ctx, config, conn, nil)
}

// isUDPNetwork 判断网络名是否 UDP 族。
func isUDPNetwork(network string) bool {
	return strings.HasPrefix(network, "udp")
}
