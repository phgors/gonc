package apps

// 结构化构造器：子命令旗标直接绑定的配置组装入口。派生逻辑（keep-open 推导、
// 网络/密码套件决策、冲突检查、日志形态）从旗标解析器内部搬到此处的明面上，
// 成为可表驱动测试的纯输入输出。cli 只做绑定与调用。

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// constructorArgv0 是构造会话的日志前缀名（与 CLI 入口一致）。
const constructorArgv0 = "gonc"

// newSessionConfig 构造会话配置基底：可切换日志与每会话默认值
// （EC 证书协商与服务器列表的默认与旧旗标默认一致）。
func newSessionConfig(logWriter io.Writer) *AppNetcatConfig {
	var swriter *termout.SwitchableWriter
	if sw, ok := logWriter.(*termout.SwitchableWriter); ok {
		// 复用，不再包一层
		swriter = sw
	} else {
		swriter = termout.NewSwitchableWriter(logWriter, true)
	}
	return &AppNetcatConfig{
		LogWriter:           swriter,
		Logger:              log.New(swriter, "", 0),
		ctx:                 context.Background(),
		muxEngine:           DefaultMuxEngine,
		muxKeepAliveTimeout: DefaultVarMuxKeepAliveTimeout,
		tlsECCertEnabled:    true,
		stunSrv:             strings.Join(easyp2p.DefaultSessionSettings().STUNServers, ","),
		mqttServers:         strings.Join(easyp2p.DefaultSessionSettings().MQTTBrokerServers, ","),
		verbose:             true,
	}
}

// settleLogging 落地 keep-open 类会话的日志形态：带时间戳与前缀
// （原解析期的 verboseWithTime 推导）。须在 keep-open 推导完成后调用。
func settleLogging(config *AppNetcatConfig) {
	if !config.verbose {
		return
	}
	if config.verboseWithTime || config.keepOpen || isAppModeRequiredKeepOpen(config) {
		config.Logger = termout.NewLog(config.LogWriter, "["+constructorArgv0+"] ", log.LstdFlags|log.Lmsgprefix)
		config.verboseWithTime = true
	}
}

// splitLocalBind 拆出本地绑定的 IP 部分（原 determineNetworkAndAddress 的
// localbind 决策）。
func splitLocalBind(config *AppNetcatConfig) error {
	if config.localbind == "" {
		return nil
	}
	localbindIP, _, err := net.SplitHostPort(config.localbind)
	if err != nil {
		return fmt.Errorf("invalid local bind address: %v", err)
	}
	config.localbindIP = localbindIP
	return nil
}

// finalizeSession 构造收尾：默认 SNI、协商配置快照与会话设置装载。
// 调用前提：listenMode/host/port 等网络派生字段已就绪。
func finalizeSession(config *AppNetcatConfig) error {
	if config.tlsSNI == "" {
		if config.listenMode {
			config.tlsSNI = "localhost"
		} else {
			config.tlsSNI = config.host
		}
	}
	if sw, ok := config.LogWriter.(*termout.SwitchableWriter); ok {
		sw.Enable(config.verbose)
	}
	var err error
	config.connConfig, err = preinitNegotiationConfig(config)
	if err != nil {
		return err
	}
	config.ctx = easyp2p.WithSessionSettings(config.ctx, config.p2pSettings())
	return nil
}

// ─── nat-check ───

// NatCheckOptions 承载 nat-check 的结构化输入。
type NatCheckOptions struct {
	// STUNServers 原始清单：逗号分隔、'@文件' 或 URL（每行一个）；
	// 留空沿用库默认清单。
	STUNServers string
	// UDP 仅探测 UDP 出口（默认探测全部）。
	UDP bool
	// IPv4 / IPv6 收窄探测的协议族；两者同置为冲突。
	IPv4, IPv6 bool
	// LocalBind 指定出口网卡/本地绑定 ip:port。
	LocalBind string
}

// NewNatCheckConfig 构造 NAT 检测会话：不建立连接，用 STUN 探测各出口的
// 公网映射与 NAT 类型。
func NewNatCheckConfig(logWriter io.Writer, o NatCheckOptions) (*AppNetcatConfig, error) {
	config := newSessionConfig(logWriter)
	config.udpProtocol = o.UDP
	config.useIPv4, config.useIPv6 = o.IPv4, o.IPv6
	config.localbind = o.LocalBind
	if o.STUNServers != "" {
		config.stunSrv = o.STUNServers
	}

	if err := firstInit(config); err != nil {
		return nil, err
	}
	// 探测是功能模块而非连接会话；STUN 清单经 ctx 设置随探测下发。
	config.featureModulesRun = append(config.featureModulesRun, "nat-checker")
	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}
	if err := splitLocalBind(config); err != nil {
		return nil, err
	}
	config.network = probeNetwork(o.UDP, o.IPv4, o.IPv6)
	if err := finalizeSession(config); err != nil {
		return nil, err
	}
	return config, nil
}

// probeNetwork 推导探测模块的网络标识（原 determineNetworkAndAddress 的
// 网络决策；探测运行期自行按 udpProtocol/useIPv4/useIPv6 重导出候选集）。
func probeNetwork(udp, ipv4, ipv6 bool) string {
	network := "tcp"
	if udp {
		network = "udp"
	}
	if ipv4 {
		network += "4"
	} else if ipv6 {
		network += "6"
	}
	return network
}

// stunSet 把逗号分隔的服务器清单规整为可比较的集合（列表经随机洗牌，
// 顺序不构成行为）。
func stunSet(servers []string) map[string]bool {
	set := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	return set
}

// ─── socks5 server / client ───

// Socks5ServerOptions 承载独立 SOCKS5 服务端的结构化输入。
type Socks5ServerOptions struct {
	// Port 本地监听端口。
	Port string
	// Auth SOCKS5 用户名/密码鉴权（user:pass）。
	Auth string
	// EnableUDP / EnableBind / EnableHTTP 开放 UDP ASSOCIATE / BIND 命令 / HTTP 代理。
	EnableUDP, EnableBind, EnableHTTP bool
	// Upstream 上游代理链（仅 TCP CONNECT 转发），URL 格式逗号分隔。
	Upstream string
	// OutboundBind 出站连接的本地源地址，逗号分隔多个。
	OutboundBind string
	// ServerIP BIND/UDP ASSOCIATE 对外通告的服务器 IP。
	ServerIP string
	// TLS 监听连接启用 TLS；PSK 与 TLS 搭配防中间人；KCP 监听走 UDP 加速。
	TLS bool
	PSK string
	KCP bool
	// ACLFile 约束出网目标的 ACL 文件。
	ACLFile string
}

// NewSocks5ServerConfig 构造独立 SOCKS5 服务端会话：本地监听、每连接
// 经 :s5s 席位提供服务，keep-open 常驻接收后续连接。
func NewSocks5ServerConfig(logWriter io.Writer, o Socks5ServerOptions) (*AppNetcatConfig, error) {
	if o.Port == "" {
		return nil, fmt.Errorf("listen port is required")
	}
	config := newSessionConfig(logWriter)
	config.listenMode = true
	config.keepOpen = true
	config.tlsEnabled = o.TLS
	config.presharedKey = o.PSK
	config.kcpEnabled = o.KCP
	config.fileACL = o.ACLFile

	if err := firstInit(config); err != nil {
		return nil, err
	}
	if err := configureSecurity(config); err != nil {
		return nil, fmt.Errorf("security configuration failed: %w", err)
	}

	// :s5s 应用席位结构化选中（鉴权拆分、上游链与出站绑定解析在应用配置内）。
	appCfg, err := buildS5SConfig(logWriter, s5sSpec{
		Auth:          o.Auth,
		EnableConnect: true,
		EnableUDP:     o.EnableUDP,
		EnableBind:    o.EnableBind,
		EnableSocks5:  true,
		EnableHTTP:    o.EnableHTTP,
		Upstream:      o.Upstream,
		LocalBind:     o.OutboundBind,
		ServerIP:      o.ServerIP,
	})
	if err != nil {
		return nil, err
	}
	appCfg.AccessCtrl = config.accessControl
	if appCfg.UpstreamClient != nil && config.accessControl != nil {
		config.Logger.Printf(":s5s -x enabled: outbound ACL checks the requested host and port; resolved-IP rules cannot be verified because DNS is handled by the upstream proxy.\n")
	}
	config.runApp = lookupBuiltinApp(":s5s")
	config.runAppConfig = appCfg

	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}
	if config.kcpEnabled {
		config.udpProtocol = true
	}
	config.network = probeNetwork(config.udpProtocol, false, false)
	config.host, config.port = "", o.Port
	settleLogging(config)
	if err := finalizeSession(config); err != nil {
		return nil, err
	}
	return config, nil
}

// Socks5ClientOptions 承载 SOCKS5 客户端出网形态的结构化输入。
type Socks5ClientOptions struct {
	// Proxy SOCKS5 代理：socks5://[user:pass@]host:port[?psk=key]、
	// socks5s://（TLS）或逗号分隔的代理链。
	Proxy string
	// TLS / PSK / KCP 代理连接之上的会话层传输（与 socks5s://、?psk= 互补）。
	TLS bool
	PSK string
	KCP bool
	// TargetHost / TargetPort 经代理连接的目标。
	TargetHost, TargetPort string
}

// NewSocks5ClientConfig 构造 SOCKS5 客户端会话：经指定代理出网连接目标，
// stdio 与目标双向桥接。
func NewSocks5ClientConfig(logWriter io.Writer, o Socks5ClientOptions) (*AppNetcatConfig, error) {
	if o.Proxy == "" {
		return nil, fmt.Errorf("proxy is required")
	}
	if o.TargetHost == "" || o.TargetPort == "" {
		return nil, fmt.Errorf("target host and port are required")
	}
	config := newSessionConfig(logWriter)
	config.tlsEnabled = o.TLS
	config.presharedKey = o.PSK
	config.kcpEnabled = o.KCP
	config.proxyAddr = o.Proxy

	if err := firstInit(config); err != nil {
		return nil, err
	}
	if err := configureSecurity(config); err != nil {
		return nil, fmt.Errorf("security configuration failed: %w", err)
	}
	if err := configureProxy(config, o.Proxy); err != nil {
		return nil, err
	}
	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}
	if config.kcpEnabled {
		config.udpProtocol = true
	}
	config.network = probeNetwork(config.udpProtocol, false, false)
	config.host, config.port = o.TargetHost, o.TargetPort
	settleLogging(config)
	if err := finalizeSession(config); err != nil {
		return nil, err
	}
	return config, nil
}

// configureProxy 解析代理规格（原 configureAppMode 的 -x 分支）：
// URL 单跳、逗号分隔链，或经典串（"-tls -psk key ip:port"）。
func configureProxy(config *AppNetcatConfig, spec string) error {
	if spec == "" {
		return nil
	}
	if IsProxyURLFormat(spec) {
		parts := splitProxyChain(spec)
		if len(parts) == 1 {
			// 单跳 URL，转为 ProxyClientConfig 保持兼容
			xconfig, err := ParseProxyURL(config.LogWriter, parts[0])
			if err != nil {
				return fmt.Errorf("error parse proxy URL: %w", err)
			}
			config.arg_proxyc_Config = xconfig
			return nil
		}
		// 多跳链式代理
		chainClient, err := ParseProxyChainURL(config.LogWriter, spec)
		if err != nil {
			return fmt.Errorf("error parse proxy chain: %w", err)
		}
		config.arg_proxyc_Client = chainClient
		return nil
	}
	xconfig, err := ProxyClientConfigByCommandline(config.LogWriter, "", "", spec)
	if err != nil {
		return fmt.Errorf("error init proxy config: %w", err)
	}
	config.arg_proxyc_Config = xconfig
	return nil
}

// ─── p2p ───

// P2POptions 承载 P2P 会话的结构化输入。
type P2POptions struct {
	// SessionKey 会话密钥：<key> 直接指定、@<file> 从文件读入、
	// "." 生成随机强密钥并打印。
	SessionKey string
	// Wait / Hello 会合形态：等待对端 hello 再发起 / 发起前先打招呼。
	Wait, Hello bool
	// LAN 同网段组播握手直连；LANPassive 低频 LAN 发现（隐含 LAN）；
	// WithLANConcurrency 常规 P2P 与 LAN 发现并发竞速。
	LAN, LANPassive, WithLANConcurrency bool
	// Relay SOCKS5 中继（穿透失败前的常态中继）；
	// RelayFallback 中继回退（穿透失败后才经此转发）。两者同置时回退优先。
	Relay, RelayFallback string
	// STUNServers / MQTTBrokers 信令与发现服务器清单（逗号分隔、'@文件' 或
	// URL）；留空沿用库默认清单。
	STUNServers, MQTTBrokers string
	// LocalBind 本地出口绑定 ip:port。
	LocalBind string
	// Plain 不启用默认加密；TLS 显式启用（默认已启用）；
	// ShadowStream 轻量低特征加密；KCP / UDP 传输加速与 UDP 承载。
	Plain, TLS, ShadowStream, KCP, UDP bool
	// IPv4 / IPv6 收窄协议族；两者同置为冲突。
	IPv4, IPv6 bool
	// ACLFile 约束隧道内 SOCKS5 出网行为的 ACL 文件。
	ACLFile string
	// Link 链路隧道 L;R 配置串或本地端口（"1080"、"L;R"、s5:// 形态——
	// 与对端协商的领域配置格式，原样透传 :mux 解析）；
	// LinkAgent 链路隧道的常驻端形态。两者同置时 LinkAgent 优先。
	Link      string
	LinkAgent bool
	// ReportURL P2P 状态上报 API；ShowQRCode 终端打印会话密钥二维码；
	// Progress 显示传输进度；Quiet 减少日志输出。
	ReportURL  string
	ShowQRCode bool
	Progress   bool
	Quiet      bool
	// KeepOpen 常驻会话（连接断开后重试；linkagent / link 自动物料）。
	// MuxTunnel 会话层 mux 形态（原 -mux）。两者均不经 CLI 暴露，
	// 供库内调用方表达并发竞速的被动 mux 形态。
	KeepOpen  bool
	MuxTunnel bool
}

// NewP2PConfig 构造 P2P 会话：派生链路隧道应用形态与 keep-open、会话密钥
// 解析、网络收窄、默认密码套件（KCP+TLS/DTLS 或 ss）与中继约束。
func NewP2PConfig(logWriter io.Writer, o P2POptions) (*AppNetcatConfig, error) {
	if o.SessionKey == "" {
		return nil, fmt.Errorf("session key is required")
	}
	config := newSessionConfig(logWriter)
	if o.Quiet {
		config.verbose = false
	}
	config.autoP2P = o.SessionKey
	config.useMQTTWait = o.Wait
	config.useMQTTHello = o.Hello
	config.useLAN = o.LAN
	config.useLANPassive = o.LANPassive
	config.p2pWithLanMode = o.WithLANConcurrency
	config.proxyAddr = o.Relay
	config.proxyAddr2 = o.RelayFallback
	if o.STUNServers != "" {
		config.stunSrv = o.STUNServers
	}
	if o.MQTTBrokers != "" {
		config.mqttServers = o.MQTTBrokers
	}
	config.localbind = o.LocalBind
	config.plainTransport = o.Plain
	config.tlsEnabled = o.TLS
	config.shadowStream = o.ShadowStream
	config.kcpEnabled = o.KCP
	config.udpProtocol = o.UDP
	config.useIPv4, config.useIPv6 = o.IPv4, o.IPv6
	config.fileACL = o.ACLFile
	config.runAppLink = o.Link
	config.appMuxLinkAgent = o.LinkAgent
	config.p2pReportURL = o.ReportURL
	config.showQRCode = o.ShowQRCode
	config.progressEnabled = o.Progress
	config.keepOpen = o.KeepOpen
	config.muxEnabled = o.MuxTunnel

	if err := firstInit(config); err != nil {
		return nil, err
	}
	if err := configureSecurity(config); err != nil {
		return nil, fmt.Errorf("security configuration failed: %w", err)
	}
	if err := configureP2PAppMode(config); err != nil {
		return nil, err
	}
	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}
	if err := deriveP2PSession(config); err != nil {
		return nil, err
	}
	settleLogging(config)
	// mux 二进制 IO 预设：与 LAN 并发竞速的被动路径启动前，mux 会话不再
	// 保留控制台 IO（RunParsed 置位 ConsoleMode 后由编排层落地）。
	config.muxBinaryIO = config.p2pWithLanMode && config.useMQTTWait && isEnabledMuxMode(config)
	if err := finalizeSession(config); err != nil {
		return nil, err
	}
	return config, nil
}

// configureP2PAppMode 推导链路隧道应用形态与中继代理（原 configureAppMode
// 的 appMode 与 -x 分支）：linkagent / link 选中 :mux 席位并结构化组装
// （L;R 配置串是与对端协商的领域格式，经 :mux 解析校验），keep-open、
// 会合形态与进度随之推导。
func configureP2PAppMode(config *AppNetcatConfig) error {
	var appArgs []string
	appMode := false
	if config.appMuxLinkAgent {
		appArgs = []string{"linkagent"}
		config.useMQTTWait = true
		config.progressEnabled = true
		config.keepOpen = true
		appMode = true
	} else if config.runAppLink != "" {
		appArgs = []string{"link", config.runAppLink}
		config.useMQTTHello = true
		config.keepOpen = true
		appMode = true
	}
	if appMode {
		muxCfg, err := AppMuxConfigByArgs(config.LogWriter, appArgs)
		if err != nil {
			return fmt.Errorf("error init :mux config: %w", err)
		}
		muxCfg.AccessCtrl = config.accessControl
		config.runApp = lookupBuiltinApp(":mux")
		config.runAppConfig = muxCfg
	}

	// 中继与中继回退：同置时回退优先（穿透失败才走），与旧管线一致。
	xcommandline := config.proxyAddr
	if config.proxyAddr2 != "" {
		xcommandline = config.proxyAddr2
		config.fallbackRelayMode = true
	}
	return configureProxy(config, xcommandline)
}

// deriveP2PSession 推导 P2P 会话身份、网络与密码套件（原
// determineNetworkAndAddress 的 P2P 分支）：会话密钥解析（@文件 / 生成 /
// 弱密钥拒绝 / 二维码）、LAN 模式网络收窄为回环 IPv4、默认加密
// （UDP 场景 KCP + TLS/DTLS，ss 轻量加密）与中继约束。
func deriveP2PSession(config *AppNetcatConfig) error {
	if config.kcpEnabled || config.kcpSEnabled {
		config.udpProtocol = true
	}
	if err := splitLocalBind(config); err != nil {
		return err
	}
	config.listenMode = false

	if config.useLANPassive {
		config.useLAN = true
	}
	var network string
	if config.useLAN {
		// LAN 发现不经信令与穿透，网络收窄为回环 IPv4。
		if config.udpProtocol {
			network = "udp4"
		} else {
			network = "tcp4"
		}
	} else {
		network = "any"
		if config.udpProtocol {
			network = "udp"
		}
		if config.useIPv4 {
			network += "4"
		} else if config.useIPv6 {
			network += "6"
		}
	}

	sessionKey := config.autoP2P
	var err error
	if strings.HasPrefix(sessionKey, "@") {
		sessionKey, err = secure.ReadPSKFile(sessionKey)
		if err != nil {
			return fmt.Errorf("error reading PSK file: %w", err)
		}
	}
	if sessionKey == "." {
		sessionKey, err = secure.GenerateSecureRandomString(22)
		if err != nil {
			return fmt.Errorf("generate P2P session key failed: %w", err)
		}
		config.Logger.Printf("Keep this key secret! It is used to establish the secure P2P tunnel: %s\n", sessionKey)
	} else if secure.IsWeakPassword(sessionKey) {
		return fmt.Errorf("weak password detected")
	}
	if config.showQRCode {
		printPassphraseQRCode(config.LogWriter, "P2P passphrase QR:", sessionKey)
	}

	if !config.plainTransport {
		// 未选 plain：P2P 默认启用 TLS（UDP 场景叠加 KCP），会话密钥派生凭据。
		if config.udpProtocol {
			config.kcpEnabled = true
		}
		config.tlsEnabled = true
		config.presharedKey = sessionKey
		if config.shadowStream {
			config.MQTTHelloPayload.SetControlValue("cs", "ss")
		} else {
			config.MQTTHelloPayload.SetControlValue("cs", "tls")
		}
		if isLocalMuxMode(config) {
			config.MQTTHelloPayload.SetControlValue("mux", "1")
			if config.useLAN {
				config.MQTTHelloPayload.SetControlValue("lan", "1")
			}
		}
	}
	if isTLSEnabled(config) && config.presharedKey == "" {
		config.presharedKey = sessionKey
	}

	if hasProxyConfig(config) {
		if config.arg_proxyc_Client != nil {
			return fmt.Errorf("proxy chain is not supported with p2p mode")
		}
		if config.arg_proxyc_Config.Prot != "socks5" {
			return fmt.Errorf("only allow socks5 proxy with p2p")
		}
		if strings.HasPrefix(network, "tcp") {
			return fmt.Errorf("only allow socks5 proxy with p2p udp mode")
		}
	}

	config.network = network
	config.p2pSessionKey = sessionKey
	return nil
}
