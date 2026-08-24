package apps

// P2P 编排模块：P2P 会话的完整生命周期——会合等待（mqtt-wait/mqtt-hello）、
// 中继准备、密码套件决策、安全协商与状态上报。边界形状：小选项结构进
// （P2PSessionOptions）、协商连接经 HandleConnection 交付宿主应用层、
// 状态与进度经回调 sink 上报。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// ─── 状态上报 sink ───

// P2PStatusSink 接收一次 P2P 会话状态上报（阶段/网络/模式/对端）。
type P2PStatusSink func(sessionID, status, network, mode, peer string)

// P2PStatusReport 状态上报的 JSON 载荷。
type P2PStatusReport struct {
	Topic     string `json:"topic"`     // 上报会话 ID（沿用旧字段名 topic）
	Status    string `json:"status"`    // wait / connecting / negotiating / connected / disconnected / error
	Network   string `json:"network"`   // tcp / udp
	Mode      string `json:"mode"`      // p2p / relay
	Peer      string `json:"peer"`      // IP:port
	Timestamp int64  `json:"timestamp"` // unix time
	PID       int    `json:"pid"`       // process ID
}

// newP2PReportSink 构造状态上报 sink：向 reportURL POST JSON；
// url 为空时返回 nil（上报丢弃）。上报不再整包读取会话配置。
func newP2PReportSink(reportURL string, logger *log.Logger) P2PStatusSink {
	if reportURL == "" {
		return nil
	}
	return func(sessionID, status, network, mode, peer string) {
		report := P2PStatusReport{
			Topic:     sessionID,
			Status:    status,
			Network:   network,
			Mode:      mode,
			Peer:      peer,
			Timestamp: time.Now().Unix(),
			PID:       os.Getpid(),
		}

		body, err := json.Marshal(report)
		if err != nil {
			logger.Printf("ReportP2PStatus: marshal report: %v\n", err)
			return
		}

		req, err := http.NewRequest("POST", reportURL, bytes.NewReader(body))
		if err != nil {
			logger.Printf("ReportP2PStatus: create request: %v\n", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")

		client := &http.Client{
			Timeout: 5 * time.Second, // 控制整个请求过程
		}

		resp, err := client.Do(req)
		if err != nil {
			logger.Printf("ReportP2PStatus: http post: %v\n", err)
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode >= 300 {
			logger.Printf("ReportP2PStatus: server returned %d\n", resp.StatusCode)
			return
		}
	}
}

// newP2PReportSessionID 生成状态上报的会话标识：随机串优先，
// 熵源失败退回时间戳+PID 组合。
func newP2PReportSessionID() string {
	sessID, err := secure.GenerateSecureRandomString(10)
	if err == nil {
		return "p2p-" + sessID
	}
	return fmt.Sprintf("p2p-%d-%d", time.Now().UnixNano(), os.Getpid())
}

// ─── 编排选项 ───

// P2PSessionOptions 汇聚 P2P 编排所需的全部输入。
// 编排不感知宿主的会话配置：协商连接经 HandleConnection 交付，
// 进度显示依赖宿主运行态视图（SessionReady/ConnectionCount），
// 首连接就绪经 MarkSessionReady 回写宿主。
type P2PSessionOptions struct {
	Ctx            context.Context
	Network        string
	SessionKey     string
	LocalBind      string
	LocalBindIP    string
	MultiPath      bool
	WaitRendezvous bool // mqtt-wait 会合形态
	SendHello      bool // mqtt-hello 会合形态
	HelloPayload   easyp2p.HelloPayload
	PlainTransport bool
	ShadowStream   bool
	UDPTransport   bool
	KCPEnabled     bool // kcp/kcps 任一启用
	AutoPSK        bool
	KeepOpen       bool
	ShowProgress   bool
	RelayConfig    *ProxyClientConfig // 中继回退的 SOCKS5 配置
	FallbackRelay  bool
	NegotiationCfg *secure.NegotiationConfig
	StatusSink     P2PStatusSink
	Logger         *log.Logger
	LogWriter      io.Writer

	// HandleConnection 把协商连接交付宿主应用层（mux 分发/内置应用/stdio）。
	HandleConnection func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int
	// 以下为宿主运行态回调（进度显示与会话就绪回写）。
	SessionReady     func() bool
	ConnectionCount  func() int32
	MarkSessionReady func()
}

// kcpTransportEnabled 报告是否启用 KCP 传输（仅 UDP 承载时有意义）。
func (o *P2PSessionOptions) kcpTransportEnabled() bool {
	return o.UDPTransport && o.KCPEnabled
}

// reportStatus 经 sink 上报状态（sink 为 nil 时丢弃）。
func (o *P2PSessionOptions) reportStatus(sessionID, status, network, mode, peer string) {
	if o.StatusSink != nil {
		o.StatusSink(sessionID, status, network, mode, peer)
	}
}

// progressView 组装进度显示所需的宿主运行态视图。
func (o *P2PSessionOptions) progressView() progressDisplayView {
	return progressDisplayView{
		LogWriter: o.LogWriter,
		Ready:     o.SessionReady,
		ConnCount: o.ConnectionCount,
	}
}

// newP2PSessionOptions 从会话配置构造编排选项（宿主适配）。
func newP2PSessionOptions(ncconfig *AppNetcatConfig) *P2PSessionOptions {
	return &P2PSessionOptions{
		Ctx:            ncconfig.ctx,
		Network:        ncconfig.network,
		SessionKey:     ncconfig.p2pSessionKey,
		LocalBind:      ncconfig.localbind,
		LocalBindIP:    ncconfig.localbindIP,
		MultiPath:      ncconfig.useMutilPath,
		WaitRendezvous: ncconfig.useMQTTWait,
		SendHello:      ncconfig.useMQTTHello,
		HelloPayload:   ncconfig.MQTTHelloPayload,
		PlainTransport: ncconfig.plainTransport,
		ShadowStream:   ncconfig.shadowStream,
		UDPTransport:   ncconfig.udpProtocol,
		KCPEnabled:     ncconfig.kcpEnabled || ncconfig.kcpSEnabled,
		AutoPSK:        ncconfig.autoPSK,
		KeepOpen:       ncconfig.keepOpen,
		ShowProgress:   ncconfig.progressEnabled,
		RelayConfig:    ncconfig.arg_proxyc_Config,
		FallbackRelay:  ncconfig.fallbackRelayMode,
		NegotiationCfg: ncconfig.connConfig,
		StatusSink:     newP2PReportSink(ncconfig.p2pReportURL, ncconfig.Logger),
		Logger:         ncconfig.Logger,
		LogWriter:      ncconfig.LogWriter,
		HandleConnection: func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int {
			return handleP2PConnection(console, ncconfig, nconn, statsIn, statsOut)
		},
		SessionReady:     func() bool { return ncconfig.sessionReady },
		ConnectionCount:  func() int32 { return atomicLoadConnectionCount(ncconfig) },
		MarkSessionReady: func() { ncconfig.sessionReady = true },
	}
}

// ─── 会话入口与模式分派 ───

// startP2PProgress 按选项启动进度显示；返回的 stop 须在会话结束时调用。
func startP2PProgress(opts *P2PSessionOptions, statsIn, statsOut *termout.ProgressStats) func() {
	if !opts.ShowProgress {
		return func() {}
	}
	wg := &sync.WaitGroup{}
	done := make(chan bool)
	showProgressView(opts.progressView(), statsIn, statsOut, done, wg)
	return func() {
		done <- true
		wg.Wait()
	}
}

// runP2PSession 建立并维护常规 P2P 会话：keep-open 常驻形态失败后 10 秒
// 重试；会合形态下连接以 goroutine 交付，断开后自动回到拨号循环。
func runP2PSession(console net.Conn, opts *P2PSessionOptions) int {
	statsIn := termout.NewProgressStats()
	statsOut := termout.NewProgressStats()
	defer startP2PProgress(opts, statsIn, statsOut)()

	if opts.KeepOpen {
		for {
			select {
			case <-opts.Ctx.Done():
				opts.Logger.Printf("P2P stopped\n")
				return 0
			default:
			}

			nconn, err := dialP2P(opts)
			if err != nil {
				if opts.Ctx.Err() != nil {
					opts.Logger.Printf("P2P stopped\n")
					return 0
				}
				opts.Logger.Printf("P2P failed: %v\n", err)
				opts.Logger.Printf("Will retry in 10 seconds...\n")
				select {
				case <-opts.Ctx.Done():
					opts.Logger.Printf("P2P stopped\n")
					return 0
				case <-time.After(10 * time.Second):
				}
				continue
			}

			if opts.WaitRendezvous {
				go func(c *secure.NegotiatedConn) {
					addr := c.RemoteAddr().String()
					opts.HandleConnection(console, c, statsIn, statsOut)
					opts.Logger.Printf("Disconnected from: %s\n", addr)
				}(nconn)
			} else {
				addr := nconn.RemoteAddr().String()
				opts.HandleConnection(console, nconn, statsIn, statsOut)
				opts.Logger.Printf("Disconnected from: %s\n", addr)
			}
			select {
			case <-opts.Ctx.Done():
				opts.Logger.Printf("P2P stopped\n")
				return 0
			case <-time.After(2 * time.Second):
			}
		}
	} else {
		nconn, err := dialP2P(opts)
		if err != nil {
			opts.Logger.Printf("P2P failed: %v\n", err)
			return 1
		}
		return opts.HandleConnection(console, nconn, statsIn, statsOut)
	}
}

// ─── 拨号链路：会合等待 → 中继准备 → NAT 穿透 → 安全协商 ───

// ensureSignalingReady 会合形态的信令准备（mqtt-wait 等待 / mqtt-hello 打招呼），
// 返回对端 salt（用于派生单对 topic）与信令会话。
func ensureSignalingReady(opts *P2PSessionOptions, reportSessionID string) (string, easyp2p.SignalingSession, error) {
	var err error
	var salt string
	var signal easyp2p.SignalingSession

	if opts.WaitRendezvous {
		opts.reportStatus(reportSessionID, "wait", opts.Network, "", "")
		salt, signal, err = easyp2p.MqttWaitSession(opts.Ctx, opts.SessionKey, opts.LocalBindIP, 30*time.Minute, opts.LogWriter)
		if err != nil {
			return "", nil, fmt.Errorf("mqtt-wait: %v", err)
		}
	}

	if opts.SendHello {
		opts.reportStatus(reportSessionID, "wait", opts.Network, "", "")
		salt, signal, err = easyp2p.MQTTHelloSession(opts.Ctx, opts.SessionKey, opts.LocalBindIP, opts.HelloPayload, 15*time.Second, opts.LogWriter)
		if err != nil {
			return "", nil, fmt.Errorf("mqtt-hello: %v", err)
		}
	}
	return salt, signal, nil
}

// reportP2PDialError 上报拨号失败并原样透传错误。
func reportP2PDialError(opts *P2PSessionOptions, reportSessionID string, err error) error {
	opts.reportStatus(reportSessionID, fmt.Sprintf("error:%v", err), opts.Network, "", "")
	return err
}

// dialP2P 完成一次完整的 P2P 拨号：信令会合 → 密码套件决策 → 中继准备 →
// 地址交换与 NAT 穿透 → 安全协商。
//
// 上游: runP2PSession · dialP2PMultipath
// 下游: easyp2p.MqttWaitSession/MQTTHelloSession → Easy_P2P_MPWithOptions →
//
//	p2pSecureNegotiation → secure.DoNegotiationContext
//
// 不变量: 成功返回的连接已叠加密码层、挂好断开上报与 hello 载荷；
//
//	失败或穿透成功后未选用的中继连接必须关闭
func dialP2P(opts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
	reportSessionID := newP2PReportSessionID()
	// 使用对端 push 过来的 salt 构建仅与对端单独共享的 topic，
	// 避免地址交换时多个端点在同一名义主题下相互错乱。

	topicSalt, mqttSignalSession, err := ensureSignalingReady(opts, reportSessionID)
	if err != nil {
		return nil, reportP2PDialError(opts, reportSessionID, err)
	}
	if mqttSignalSession != nil {
		defer mqttSignalSession.Close()
	}

	cipherSuite := ""
	if opts.PlainTransport {
		cipherSuite = "plain"
	} else if opts.ShadowStream {
		cipherSuite = "ss"
	} else {
		cipherSuite = "tls"
	}
	var helloPayload easyp2p.HelloPayload
	if opts.WaitRendezvous && !opts.SendHello {
		helloPayload = easyp2p.HelloPayloadFromString(topicSalt)

		if cs, ok := helloPayload.GetControlValue("cs"); ok {
			switch cs {
			case "ss", "tls", "plain":
				cipherSuite = cs
			default:
				return nil, fmt.Errorf("unsupported cipher suite from hello payload: %s", cs)
			}
		}
	}

	// ─── 经信令交换地址后的 NAT 穿透（STUN/中继回退）───
	opts.reportStatus(reportSessionID, "connecting", opts.Network, "", "")
	var relayConn *easyp2p.RelayPacketConn
	socks5UDPClient, err := CreateSocks5UDPClient(opts.RelayConfig)
	if err != nil {
		opts.reportStatus(reportSessionID, fmt.Sprintf("error: socks5: %v", err), opts.Network, "", "")
		return nil, fmt.Errorf("prepare socks5 UDP client failed: %v", err)
	} else if socks5UDPClient != nil {
		relayConn = &easyp2p.RelayPacketConn{
			PacketConn: socks5UDPClient,
		}
		if opts.FallbackRelay {
			relayConn.FallbackMode = true
		}
	}

	// sessionKey+topicSalt 组成仅与对端共享的 MQTT topic。
	p2pOptions := easyp2p.EasyP2PMPOptions{}
	p2pOptions.Bind = opts.LocalBind
	p2pOptions.RelayConn = relayConn
	p2pOptions.LogWriter = opts.LogWriter
	p2pOptions.Signal = mqttSignalSession
	connInfo, err := easyp2p.Easy_P2P_MPWithOptions(
		opts.Ctx,
		opts.Network,
		opts.SessionKey+topicSalt,
		p2pOptions,
	)
	if err != nil {
		if relayConn != nil {
			relayConn.Close()
		}
		return nil, reportP2PDialError(opts, reportSessionID, err)
	}
	if !connInfo.RelayUsed && relayConn != nil {
		relayConn.Close()
	}
	statusMode := "P2P"
	if connInfo.RelayMode {
		statusMode = "Relay"
	}

	statusNetwork := strings.Join(connInfo.NetworksUsed, "+")
	opts.reportStatus(reportSessionID, "negotiating", statusNetwork, statusMode, connInfo.PeerAddress)

	rawconn := connInfo.Conns[0]
	nconn, err := p2pSecureNegotiation(opts, connInfo, cipherSuite)
	if err != nil {
		rawconn.Close()
		return nil, reportP2PDialError(opts, reportSessionID, err)
	}
	if nconn.IsUDP {
		proxyRemoteAddr := ""
		if pktConn, ok := rawconn.(*netx.ConnFromPacketConn); ok {
			if s5conn, ok := pktConn.PacketConn.(*Socks5UDPPacketConn); ok {
				proxyRemoteAddr = s5conn.GetUDPAssociateAddr().String()
			}
		}
		if proxyRemoteAddr != "" {
			opts.Logger.Printf("UDP ready for: %s -> %s -> %s\n", rawconn.LocalAddr().String(), proxyRemoteAddr, rawconn.RemoteAddr().String())
		} else {
			opts.Logger.Printf("UDP ready for: %s -> %s\n", rawconn.LocalAddr().String(), rawconn.RemoteAddr().String())
		}
	} else {
		opts.Logger.Printf("Connected to: %s\n", rawconn.RemoteAddr().String())
	}
	opts.reportStatus(reportSessionID, "connected", statusNetwork, statusMode, connInfo.PeerAddress)
	nconn.AddOnClose(func() {
		opts.reportStatus(reportSessionID, "disconnected", statusNetwork, statusMode, connInfo.PeerAddress)
	})
	nconn.MQTTHelloCtrlPayload = helloPayload.CtrlString()
	nconn.MQTTHelloAppPayload = helloPayload.AppString()
	return nconn, nil
}

// p2pSecureNegotiation 按决策好的密码套件在穿透连接上叠加安全协商层。
func p2pSecureNegotiation(opts *P2PSessionOptions, connInfo *easyp2p.P2PConnInfo, cipherSuite string) (*secure.NegotiatedConn, error) {
	conn := connInfo.Conns[0]
	config := *opts.NegotiationCfg
	config.IsClient = connInfo.IsClient

	switch cipherSuite {
	case "plain":
		if strings.HasPrefix(conn.LocalAddr().Network(), "udp") {
			if strings.HasPrefix(config.SecureLayer, "tls") {
				config.SecureLayer = "dtls"
			} else if strings.HasPrefix(config.SecureLayer, "ss") {
				config.SecureLayer = "dss"
			}
		}
		if opts.AutoPSK {
			config.Key = string(connInfo.SharedKey[:])
			config.KeyType = "ECDHE"
		}
	case "ss":
		config.Key = string(connInfo.SharedKey[:])
		config.KeyType = "ECDHE"

		if strings.HasPrefix(conn.LocalAddr().Network(), "udp") {
			config.KcpWithUDP = true
			config.SecureLayer = "dss"
		} else {
			config.KcpWithUDP = false
			config.SecureLayer = "ss"
		}
	case "", "tls":
		config.Key = opts.SessionKey
		config.KeyType = "PSK"

		if strings.HasPrefix(conn.LocalAddr().Network(), "udp") {
			config.KcpWithUDP = true
			config.SecureLayer = "dtls"
		} else {
			config.KcpWithUDP = false
			config.SecureLayer = "tls13"
		}
	default:
		return nil, fmt.Errorf("unsupported cipher suite: %s", cipherSuite)
	}

	return secure.DoNegotiationContext(opts.Ctx, &config, conn, opts.Logger)
}
