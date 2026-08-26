package p2p

// 每会话设置：取代原跨包可变全局量（STUN/MQTT 服务器列表、信令主题前缀、
// 穿透探测旋钮）。设置随 context 进入 P2P 库，未携带处回落默认值；
// 同一进程内并行会话各自携带互不干扰。

import "context"

// SessionSettings 是一次 P2P 会话的库级设置。
type SessionSettings struct {
	MQTTBrokerServers       []string // 信令 broker 列表
	STUNServers             []string // NAT 检测用的 STUN 服务器列表
	TopicExchange           string   // 信令主题前缀
	PunchingShortTTL        int      // 先发侧穿透探测包的短 TTL
	PunchingRandomPortCount int      // 随机端口穿透探测的数量上限

	// DebugDisableMEPCap 广播能力清单时关闭多出口并行 UDP 打洞能力
	//（对端老版本互操作调试；原 CAP_MEP_DEBUG=0 环境变量抬升入册——
	// 环境变量属接口外隐形旁路，照 RoleDebug 先例可见化）。
	DebugDisableMEPCap bool
	// DebugSuppressPunchSend 抑制 UDP 执行器的主动打洞发包（生日悖论
	// 概率验证专用；原 BIPA_DEBUG=1 环境变量抬升入册。生产恒 false：
	// 置位只收包不发，打洞必然失败）。
	DebugSuppressPunchSend bool
}

// DefaultSessionSettings 返回默认设置（原包级全局量的默认值）。库默认
// 只含中立公共设施（公共 broker 与 STUN）——品牌自有服务器属调用方的
// 部署决策，经 WithSessionSettings 追加（库零品牌依赖）。
func DefaultSessionSettings() *SessionSettings {
	return &SessionSettings{
		MQTTBrokerServers: []string{
			"tcp://broker.hivemq.com:1883",
			"tcp://broker.emqx.io:1883",
			"tcp://test.mosquitto.org:1883",
		},
		STUNServers: []string{
			"tcp://turn.cloudflare.com:80",
			"udp://turn.cloudflare.com:53?3478",
			"udp://stun.l.google.com:19302",
			"stun.miwifi.com:3478",
			"global.turn.twilio.com:3478",
			"stun.nextcloud.com:443",
		},
		TopicExchange:           "nat-exchange/",
		PunchingShortTTL:        defaultPunchingShortTTL,
		PunchingRandomPortCount: 600,
	}
}

type sessionSettingsKey struct{}

// WithSessionSettings 把会话设置放进 ctx（父 ctx 的设置被覆盖）。
func WithSessionSettings(ctx context.Context, settings *SessionSettings) context.Context {
	return context.WithValue(ctx, sessionSettingsKey{}, settings)
}

// SessionSettingsFromContext 取会话设置；未携带时回落默认设置。
func SessionSettingsFromContext(ctx context.Context) *SessionSettings {
	if ctx != nil {
		if s, ok := ctx.Value(sessionSettingsKey{}).(*SessionSettings); ok && s != nil {
			return s
		}
	}
	return DefaultSessionSettings()
}
