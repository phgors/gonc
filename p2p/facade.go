package p2p

// Listen/Dial 门面：把打洞执行器、hello 会合与常驻接纳器收拢为仿 net 包
// 的两个角色动词——监听方（p2p.Listen → Listener.Accept）常驻等待并逐一
// 接纳对端，拨号方（p2p.Dial）主动发起会合与穿透。两侧返回前均已完成
// 安全协商，连接对象（Conn）内嵌 net.Conn 并携带对端标识（tid）元数据。
// 术语与裁决见 CONTEXT.md（监听/拨号）与 docs/adr/0014。

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v3/p2p/secure"
)

// errEmptySessionKey 会话密钥为空（密钥是身份凭证与主题派生原料，必填）。
var errEmptySessionKey = errors.New("p2p: session key is required")

// errUnsupportedCipherSuite 不认识的密码套件意向（拼错必须报错而非静默
// 落入默认套件）。
func errUnsupportedCipherSuite(suite string) error {
	return fmt.Errorf("p2p: unsupported cipher suite: %s", suite)
}

// Config 门面配置（Listen 与 Dial 共用）。零值即可用：网络默认 tcp、
// 密码套件默认 tls；SessionKey 为必填的会话密钥（空串时 Listen/Dial
// 直接报错——密钥是身份凭证与信令主题派生的原料）。
type Config struct {
	// Network 传输网络："tcp" 或 "udp"。空串取 "tcp"。
	Network string
	// SessionKey 会话密钥：双方共知的口令，兼作 PSK 与信令主题派生原料。
	SessionKey string
	// LocalBind 本地绑定地址（host:port，可空）。空串由执行器自选。
	LocalBind string
	// LocalIP 连信令 broker 的源地址（ip-only，可空）。
	LocalIP string
	// CipherSuite 密码套件意向："tls"（默认）或 "ss"；经会合载荷的控制段
	// 送达等待侧，两侧协商同一套件。拨号侧空串取 "tls"。
	CipherSuite string
	// MaxInFlight 等待侧同时接纳的对端数上限（<=0 取 16）。仅 Listen 消费。
	MaxInFlight int
	// LogWriter 接收诊断日志。nil 归一为 io.Discard。
	LogWriter io.Writer
	// NewSignal 信令源工厂（信令 seam）：nil 时生产自建真 MQTT 会话；
	// 测试注入回环 hub 的 NewSession 即可进程内驱动全链。两侧各自按需
	// 调用（等待侧接纳器初次与断线重建，拨号侧每次拨号一次）。
	NewSignal func(ctx context.Context, logWriter io.Writer) (SignalingSession, error)
}

// normalized 补齐零值默认（网络、套件、日志）并校验会话密钥非空。
func (cfg Config) normalized() (Config, error) {
	if cfg.SessionKey == "" {
		return cfg, errEmptySessionKey
	}
	if cfg.Network == "" {
		cfg.Network = "tcp"
	}
	if cfg.CipherSuite == "" {
		cfg.CipherSuite = "tls"
	}
	switch cfg.CipherSuite {
	case "tls", "ss":
	default:
		return cfg, errUnsupportedCipherSuite(cfg.CipherSuite)
	}
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	return cfg, nil
}

// Conn 协商完毕的 P2P 会话连接：内嵌 net.Conn（可直接读写），并携带
// 对端标识（tid）等元数据——tid 由会合阶段生成、随 salt 进连接对象，
// 供进度展示与日志关联使用，无需额外通道。
type Conn struct {
	net.Conn
	tid string
}

// Tid 对端标识（会合阶段生成的随机 salt，剥离 hello 载荷控制段后的纯
// 标识）。监听侧与拨号侧同一条会话返回相同 tid。
func (c *Conn) Tid() string { return c.tid }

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

// ShortTid 取 tid 可读短形（前 6 字符）供日志与进度前缀使用。
func (c *Conn) ShortTid() string { return ShortTid(c.tid) }

// dialRendezvousTimeout 会合（SYN@/ACK@ 交换）的单轮超时。
const dialRendezvousTimeout = 15 * time.Second

// establish 在已知 salt 与信令会话上完成建连尾段：套件决策（等待侧从
// tid 携带的控制段读取对端意向）→ 打洞执行器 → 安全协商。
//
// 上游: Dial（拨号侧）· Listener 的 PeerDial（等待侧）
// 下游: Easy_P2P_MPWithOptions → secure.NegotiationIntent.ApplyTo →
//
//	secure.DoNegotiationContext
//
// 不变量: signal 归调用方所有（拨号侧随拨号关闭/等待侧为接纳器共享会话），
//
//	本函数不关闭；成功返回的连接已叠加密码层
func establish(ctx context.Context, cfg Config, topicSalt string, saltCarriesPayload bool, signal SignalingSession) (*secure.NegotiatedConn, error) {
	cipherSuite := cfg.CipherSuite
	if saltCarriesPayload {
		// 等待侧/拨号侧共用：tid 兼作 hello 载荷（控制段携带 cs 意图）。
		helloPayload := HelloPayloadFromString(topicSalt)
		if cs, ok := helloPayload.GetControlValue("cs"); ok {
			switch cs {
			case "ss", "tls":
				cipherSuite = cs
			default:
				return nil, errUnsupportedCipherSuite(cs)
			}
		}
	}

	connInfo, err := Easy_P2P_MPWithOptions(ctx, cfg.Network, cfg.SessionKey+topicSalt, EasyP2PMPOptions{
		Bind:      cfg.LocalBind,
		LogWriter: cfg.LogWriter,
		Signal:    signal,
	})
	if err != nil {
		return nil, err
	}
	return negotiate(ctx, cfg, connInfo, cipherSuite)
}

// negotiate 按决策好的密码套件在穿透连接上叠加安全协商层：套件意图在此
// 组装、经 secure.NegotiationIntent.ApplyTo 落地（矩阵唯一来源在 secure
// 侧）。tls 走 PSK + 会话密钥派生的 ECDSA 证书（双端确定性派生互验），
// ss 走 ECDHE（密钥由信令交换派生）；UDP 承载恒叠 KCP。
//
// 上游: establish（建连尾段）
// 下游: secure.GenerateECDSACertificate · NegotiationIntent.ApplyTo ·
//
//	secure.DoNegotiationContext
//
// 不变量: 角色以执行器的 IsClient 决策为准（非 Listen/Dial 侧位）；
//
//	协商完成前连接不可用
func negotiate(ctx context.Context, cfg Config, connInfo *P2PConnInfo, cipherSuite string) (*secure.NegotiatedConn, error) {
	conn := connInfo.Conns[0]
	config := secure.NewNegotiationConfig()
	isUDP := false
	if conn.LocalAddr() != nil {
		isUDP = isUDPNetwork(conn.LocalAddr().Network())
	}

	var intent secure.NegotiationIntent
	intent.IsClient = connInfo.IsClient
	intent.IsUDP = isUDP
	switch cipherSuite {
	case "tls":
		cert, err := secure.GenerateECDSACertificate("", cfg.SessionKey)
		if err != nil {
			return nil, err
		}
		config.Certs = []tls.Certificate{*cert}
		intent.UseTLS = true
		intent.TLSLayer = "tls13"
		intent.KCP = isUDP
		intent.KeyType = "PSK"
		intent.Key = cfg.SessionKey
	case "ss":
		intent.KCP = isUDP
		intent.KeyType = "ECDHE"
		intent.Key = string(connInfo.SharedKey[:])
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
