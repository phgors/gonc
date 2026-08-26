package apps

// P2P 编排模块：P2P 会话的完整生命周期——会合等待（mqtt-wait/mqtt-hello）、
// 中继准备、密码套件决策、安全协商与状态上报。边界形状：小选项结构进
// （P2PSessionOptions）、协商连接经 HandleConnection 交付宿主应用层、
// 状态与进度经回调 sink 上报。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/termout"
	"github.com/threatexpert/gonc/v3/p2p"
	"github.com/threatexpert/gonc/v3/p2p/secure"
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
	WaitRendezvous bool // mqtt-wait 会合形态（等待侧，经接纳器）
	SendHello      bool // mqtt-hello 会合形态（呼叫侧）
	HelloPayload   p2p.HelloPayload
	PlainTransport bool
	ShadowStream   bool
	KeepOpen       bool
	ShowProgress   bool
	// MaxAdmissions 等待侧同时接纳的对端数上限（<=0 取接纳器默认 16）；
	// 超限的接入请求被丢弃，排队语义由呼叫端会合超时与重试承载。
	MaxAdmissions  int
	RelayConfig    *ProxyClientConfig // 中继回退的 SOCKS5 配置
	FallbackRelay  bool
	NegotiationCfg *secure.NegotiationConfig
	StatusSink     P2PStatusSink
	Logger         *log.Logger
	LogWriter      io.Writer
	// NewSignal 信令源供给（测试注入回环 adapter 即可进程内驱动全链）：
	// 呼叫侧每次拨号尝试供给一个会话（随尝试关闭）；等待侧供接纳器初次
	// 建立与断线重建。nil 时各自走生产行为自建真 MQTT 会话。
	NewSignal func(ctx context.Context, logWriter io.Writer) (p2p.SignalingSession, error)

	// HandleConnection 把协商连接交付宿主应用层（内置应用/stdio）。
	HandleConnection func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int
	// 以下为宿主运行态回调（进度显示与会话就绪回写）。
	SessionReady     func() bool
	ConnectionCount  func() int32
	MarkSessionReady func()
	// 接纳进度回调（等待侧并行接纳的运行态视图）：EnterAdmission/
	// ExitAdmission 由流水线首尾调用，AdmittingCount 供进度渲染。
	EnterAdmission func()
	ExitAdmission  func()
	AdmittingCount func() int32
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
		Progress:  asProgressFace(o.LogWriter),
		LogWriter: o.LogWriter,
		Ready:     o.SessionReady,
		ConnCount: o.ConnectionCount,
		Accepting: o.AdmittingCount,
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
		WaitRendezvous: ncconfig.useMQTTWait,
		SendHello:      ncconfig.useMQTTHello,
		HelloPayload:   ncconfig.MQTTHelloPayload,
		PlainTransport: ncconfig.plainTransport,
		ShadowStream:   ncconfig.shadowStream,
		KeepOpen:       ncconfig.keepOpen,
		ShowProgress:   ncconfig.progressEnabled,
		// MaxAdmissions 等待侧接纳并发上限（--linkagent-concurrency）。
		MaxAdmissions:  ncconfig.linkagentConcurrency,
		RelayConfig:    ncconfig.arg_proxyc_Config,
		FallbackRelay:  ncconfig.fallbackRelayMode,
		NegotiationCfg: ncconfig.connConfig,
		StatusSink:     newP2PReportSink(ncconfig.p2pReportURL, ncconfig.Logger),
		Logger:         ncconfig.Logger,
		LogWriter:      ncconfig.LogWriter,
		HandleConnection: func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int {
			return handleNegotiatedConnection(console, ncconfig, nconn, statsIn, statsOut)
		},
		SessionReady:     func() bool { return ncconfig.runtime.isReady() },
		ConnectionCount:  func() int32 { return ncconfig.runtime.connectionCount() },
		MarkSessionReady: func() { ncconfig.runtime.markReady() },
		EnterAdmission:   func() { ncconfig.runtime.enterAdmission() },
		ExitAdmission:    func() { ncconfig.runtime.exitAdmission() },
		AdmittingCount:   func() int32 { return ncconfig.runtime.admittingCount() },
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

// runP2PSession 建立并维护常规 P2P 会话。等待侧（会合等待形态）整体走
// 接纳器（并行接纳，常驻性与并发度正交——裁决见 docs/adr/0013）；呼叫侧
// keep-open 常驻形态失败后 10 秒重试；单发形态一次拨号即返。
func runP2PSession(console net.Conn, opts *P2PSessionOptions) int {
	statsIn := termout.NewProgressStats()
	statsOut := termout.NewProgressStats()
	defer startP2PProgress(opts, statsIn, statsOut)()

	if opts.WaitRendezvous {
		return runWaitAcceptorSession(console, opts, statsIn, statsOut)
	}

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

			addr := nconn.RemoteAddr().String()
			opts.HandleConnection(console, nconn, statsIn, statsOut)
			opts.Logger.Printf("Disconnected from: %s\n", addr)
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

// ─── 等待侧：监听门面编排 ───

// runWaitAcceptorSession 等待侧会话：经 p2p.Listen 门面常驻接纳多个对端
// （每个已认领的接入一条独立流水线，四事件回调接进度与状态上报）；
// KeepOpen 区分常驻与单发——常驻形态（linkagent）循环 Accept 至 ctx 取
// 消、每连接以本会话的 goroutine 服务，单发形态（裸 --wait）Accept 一次
// 后宿主 Close、由调用方同步服务即返（库不做自动关闭的隐式魔法）。
//
// 上游: runP2PSession（WaitRendezvous 分派）
// 下游: p2p.Listen/Accept → conn.Negotiated/Info（元数据接线）
// 不变量: 超限/失败的接入由呼叫端会合超时与重试兜底，本侧不排队；
//
//	进度行呈现（Admitting/Connected/Disconnected、| admitting N）与
//	门面化之前等价
func runWaitAcceptorSession(console net.Conn, opts *P2PSessionOptions, statsIn, statsOut *termout.ProgressStats) int {
	opts.reportStatus("", "wait", opts.Network, "", "")

	// 每对端的上报会话 id：OnAdmit 建账、OnPeerConnected 消费（tid 锚点）。
	var reportMu sync.Mutex
	reportIDs := make(map[string]string)
	reportID := func(tid string) string {
		reportMu.Lock()
		defer reportMu.Unlock()
		return reportIDs[tid]
	}

	p2pOpts := buildFacadeOptions(opts)
	// 并发接纳上限（--linkagent-concurrency，<=0 由库默认 16 兜底）。
	p2pOpts.MaxInFlight = opts.MaxAdmissions
	acceptedCh := make(chan *p2p.Conn, 1)
	failCh := make(chan struct{}, 1)
	p2pOpts.OnAdmit = func(tid string) {
		if opts.EnterAdmission != nil {
			opts.EnterAdmission()
		}
		// 每对端一行生命周期：前缀 tid 短形（地址交换前的可读锚点），
		// 建连后由 "Connected to: <addr>" 接续（tid → 地址切换）。
		opts.Logger.Printf("Admitting peer %s…\n", p2p.ShortTid(tid))
		reportMu.Lock()
		reportIDs[tid] = newP2PReportSessionID()
		reportMu.Unlock()
		opts.reportStatus(reportID(tid), "connecting", opts.Network, "", "")
	}
	p2pOpts.OnPeerConnected = func(conn *p2p.Conn) {
		reportPeerConnected(opts, reportID(conn.Tid()), conn.Info(), conn.Negotiated())
	}
	p2pOpts.OnAdmitDone = func(tid string, err error) {
		if err == nil {
			// 成功路径：上报会话 id 已被 OnPeerConnected 消费，就此清账
			//（常驻形态长跑不得累积）。
			reportMu.Lock()
			delete(reportIDs, tid)
			reportMu.Unlock()
			return
		}
		if opts.Ctx.Err() == nil {
			opts.Logger.Printf("Peer %s admission failed: %v\n", p2p.ShortTid(tid), err)
		}
		opts.reportStatus(reportID(tid), fmt.Sprintf("error:%v", err), opts.Network, "", "")
		if opts.ExitAdmission != nil {
			opts.ExitAdmission()
		}
		reportMu.Lock()
		delete(reportIDs, tid)
		reportMu.Unlock()
		if !opts.KeepOpen {
			// 单发失败信号：接收方可能已退出（首个失败/成功已被消费），
			// 阻塞发送会卡死接纳流水线进而卡死 Close——ctx 兜底放弃。
			select {
			case failCh <- struct{}{}:
			case <-opts.Ctx.Done():
			}
		}
	}

	ln, err := p2p.Listen(opts.Ctx, p2pOpts)
	if err != nil {
		opts.Logger.Printf("P2P failed: %v\n", err)
		return 1
	}
	defer ln.Close()

	if opts.KeepOpen {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				break // ctx 取消：常驻形态收摊
			}
			go func(conn *p2p.Conn) {
				nconn := conn.Negotiated()
				addr := conn.Info().Conns[0].RemoteAddr().String()
				opts.HandleConnection(console, nconn, statsIn, statsOut)
				opts.Logger.Printf("Disconnected from: %s\n", addr)
				if opts.ExitAdmission != nil {
					opts.ExitAdmission()
				}
			}(conn)
		}
		opts.Logger.Printf("P2P stopped\n")
		return 0
	}

	// 单发：Accept 一次即 Close，宿主同步服务；接纳失败（无连接可交付）
	// 以旧形态同语义返回失败。
	go func() {
		conn, _ := ln.Accept()
		if conn != nil {
			// 接收方可能已退出（失败/取消先赢）：ctx 兜底关闭，防泄漏。
			select {
			case acceptedCh <- conn:
			case <-opts.Ctx.Done():
				conn.Close()
			}
		}
	}()
	select {
	case conn := <-acceptedCh:
		ln.Close()
		if opts.ExitAdmission != nil {
			opts.ExitAdmission()
		}
		return opts.HandleConnection(console, conn.Negotiated(), statsIn, statsOut)
	case <-failCh:
		return 1
	case <-opts.Ctx.Done():
		opts.Logger.Printf("P2P stopped\n")
		return 0
	}
}

// ─── 呼叫侧拨号链路：会合打招呼 → 中继准备 → NAT 穿透 → 安全协商 ───

// ensureSignalingReady 旧对称直拨形态的信令准备：取注入的信令源供
// 地址交换全程使用（nil 注入 = 生产行为由执行器自建真 MQTT）。会合
// 形态不经此（dialP2PViaFacade 经门面完成）。
func ensureSignalingReady(opts *P2PSessionOptions) (p2p.SignalingSession, error) {
	if opts.NewSignal == nil {
		return nil, nil
	}
	signal, err := opts.NewSignal(opts.Ctx, opts.LogWriter)
	if err != nil {
		return nil, fmt.Errorf("signal source: %w", err)
	}
	return signal, nil
}

// reportP2PDialError 上报拨号失败并原样透传错误。
func reportP2PDialError(opts *P2PSessionOptions, reportSessionID string, err error) error {
	opts.reportStatus(reportSessionID, fmt.Sprintf("error:%v", err), opts.Network, "", "")
	return err
}

// dialP2P 完成呼叫侧的一次完整拨号。会合形态（--hello，SendHello）经
// p2p.Dial 门面完成——apps 不再触碰打洞/会合内部件，SOCKS5 中继经
// 适配器（socks5RelayDialer）注入库的中继缝；非会合的旧对称直拨形态
// （双方不经 hello 直接地址交换）无门面对应物，沿用既有内部链路。
// 等待侧不经此（接纳器的流水线直接调 dialP2PFromSalt，06 号票切换）。
//
// 上游: runP2PSession（呼叫侧 keep-open/单发）
// 下游: dialP2PViaFacade（会合形态）· ensureSignalingReady → dialP2PFromSalt（旧对称形态）
// 不变量: 本轮信令会话随拨号结束关闭；用户可见输出（进度行/状态上报/
//
//	连接语义）与门面化之前一致
func dialP2P(opts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
	reportSessionID := newP2PReportSessionID()
	if opts.SendHello {
		return dialP2PViaFacade(opts, reportSessionID)
	}
	// 使用对端 push 过来的 salt 构建仅与对端单独共享的 topic，
	// 避免地址交换时多个端点在同一名义主题下相互错乱。
	mqttSignalSession, err := ensureSignalingReady(opts)
	if err != nil {
		return nil, reportP2PDialError(opts, reportSessionID, err)
	}
	if mqttSignalSession != nil {
		defer mqttSignalSession.Close()
	}
	return dialP2PFromSalt(opts.Ctx, opts, "", false, mqttSignalSession, reportSessionID)
}

// legacyDialErrorText 把门面拨号错误还原为旧管线词汇（会合段失败旧文案
// "mqtt-hello: %v"、其余去门面前缀原样透传）——用户可见输出不随门面化
// 变化。门面错误文案演进时此处是唯一对齐点。
func legacyDialErrorText(err error) error {
	msg := err.Error()
	if rest, ok := strings.CutPrefix(msg, "p2p dial: rendezvous: "); ok {
		return fmt.Errorf("mqtt-hello: %v", rest)
	}
	if rest, ok := strings.CutPrefix(msg, "p2p dial: "); ok {
		return errors.New(rest)
	}
	return err
}

// goncRendezvousSalt 会合 salt 的 gonc 公开约定值（库不持默认——密钥
// 材料归调用方决定；原 p2p.DefaultSalt 抬升到 gonc 侧）。
const goncRendezvousSalt = "mqtt-topic-gonc-wait"

// goncWaitTopicPrefix 会合（wait）主题前缀的 gonc 公开约定值（原库内
// 硬编码 "nat-exchange-wait/"，抬升到调用方决定）。
const goncWaitTopicPrefix = "nat-exchange-wait/"

// buildFacadeOptions 从编排选项组装门面 Options（密钥/salt/会合主题前缀/
// 套件/协商快照/信令源/日志器；等待侧另接并发上限与事件回调，呼叫侧由
// dialP2PViaFacade 自取）。中继回退：SOCKS5 配置可用才注入适配器（与旧
// 管线的空配置等无中继判定一致）；--relay-fallback 语义透传。
func buildFacadeOptions(opts *P2PSessionOptions) p2p.Options {
	cipherSuite := "tls"
	if opts.PlainTransport {
		cipherSuite = "plain"
	} else if opts.ShadowStream {
		cipherSuite = "ss"
	}

	p2pOpts := p2p.Options{
		Network:         opts.Network,
		SessionKey:      opts.SessionKey,
		Salt:            goncRendezvousSalt,
		WaitTopicPrefix: goncWaitTopicPrefix,
		LocalBind:       opts.LocalBind,
		LocalIP:         opts.LocalBindIP,
		CipherSuite:     cipherSuite,
		NegotiationCfg:  opts.NegotiationCfg,
		Logger:          opts.Logger,
		NewSignal:       opts.NewSignal,
	}
	if opts.RelayConfig != nil && opts.RelayConfig.Prot != "" && opts.RelayConfig.ServerHost != "" {
		p2pOpts.RelayDialer = &socks5RelayDialer{cfg: opts.RelayConfig}
		p2pOpts.RelayFallback = opts.FallbackRelay
	}
	return p2pOpts
}

// reportPeerConnected 一条连接协商完毕的收尾上报与进度行：negotiating/
// connected 状态、"Connected to:"/"UDP ready for:" 日志与断开上报挂
// OnClose——呼叫侧（dialP2PViaFacade）与等待侧（OnPeerConnected）共用，
// tid → 地址切换的进度锚点由连接元数据接续。
func reportPeerConnected(opts *P2PSessionOptions, reportSessionID string, info *p2p.P2PConnInfo, nconn *secure.NegotiatedConn) {
	statusMode := "P2P"
	if info.RelayUsed {
		statusMode = "Relay"
	}
	statusNetwork := strings.Join(info.NetworksUsed, "+")
	opts.reportStatus(reportSessionID, "negotiating", statusNetwork, statusMode, info.PeerAddress)

	rawconn := info.Conns[0]
	if nconn.IsUDP {
		proxyRemoteAddr := ""
		if ep := socks5UDPAssociateEndpoint(rawconn); ep != nil {
			proxyRemoteAddr = ep.String()
		}
		if proxyRemoteAddr != "" {
			opts.Logger.Printf("UDP ready for: %s -> %s -> %s\n", rawconn.LocalAddr().String(), proxyRemoteAddr, rawconn.RemoteAddr().String())
		} else {
			opts.Logger.Printf("UDP ready for: %s -> %s\n", rawconn.LocalAddr().String(), rawconn.RemoteAddr().String())
		}
	} else {
		opts.Logger.Printf("Connected to: %s\n", rawconn.RemoteAddr().String())
	}
	opts.reportStatus(reportSessionID, "connected", statusNetwork, statusMode, info.PeerAddress)
	nconn.AddOnClose(func() {
		opts.reportStatus(reportSessionID, "disconnected", statusNetwork, statusMode, info.PeerAddress)
	})
}

// dialP2PViaFacade 会合形态的呼叫侧拨号：组装 p2p.Options（密钥/salt/
// 套件/协商快照/中继适配器）经 p2p.Dial 完成，随后按既有形态补齐状态
// 上报与日志（tid → 地址切换的进度锚点由连接元数据接续）。
//
// 上游: dialP2P（SendHello 分派）
// 下游: p2p.Dial → conn.Negotiated/Info（元数据接线）
// 不变量: 返回前协商完毕；断开上报挂 OnClose；未用中继由库清理
func dialP2PViaFacade(opts *P2PSessionOptions, reportSessionID string) (*secure.NegotiatedConn, error) {
	p2pOpts := buildFacadeOptions(opts)

	// 会合（hello 打招呼）阶段先报 wait，拨号主段报 connecting——与旧
	// 管线（ensureSignalingReady → dialP2PFromSalt）的上报序列一致。
	opts.reportStatus(reportSessionID, "wait", opts.Network, "", "")
	opts.reportStatus(reportSessionID, "connecting", opts.Network, "", "")
	conn, err := p2p.Dial(opts.Ctx, p2pOpts)
	if err != nil {
		return nil, reportP2PDialError(opts, reportSessionID, legacyDialErrorText(err))
	}

	info := conn.Info()
	nconn := conn.Negotiated()
	reportPeerConnected(opts, reportSessionID, info, nconn)
	return nconn, nil
}

// dialP2PFromSalt 在已知 salt 与信令会话上完成拨号尾段：密码套件决策 →
// 中继准备 → 地址交换与 NAT 穿透 → 安全协商。06 号票后仅剩旧对称直拨
// 形态（非 hello 呼叫侧，salt 恒空串、不带载荷）经此——会合与等待两侧
// 均已改走 p2p.Dial/p2p.Listen 门面，本函数与 p2pSecureNegotiation 随该
// 形式的最终退役一并消亡。
//
// 上游: dialP2P（旧对称直拨分支）
// 下游: p2p.Easy_P2P_MPWithOptions → p2pSecureNegotiation →
//
//	secure.DoNegotiationContext
//
// 不变量: signal 归调用方所有（呼叫侧随拨号关闭/等待侧为接纳器共享会话），
//
//	本函数不关闭；成功返回的连接已叠加密码层、挂好断开上报；失败或穿透
//	成功后未选用的中继连接必须关闭
func dialP2PFromSalt(ctx context.Context, opts *P2PSessionOptions, topicSalt string, saltCarriesPayload bool, signal p2p.SignalingSession, reportSessionID string) (*secure.NegotiatedConn, error) {
	cipherSuite := ""
	if opts.PlainTransport {
		cipherSuite = "plain"
	} else if opts.ShadowStream {
		cipherSuite = "ss"
	} else {
		cipherSuite = "tls"
	}
	if saltCarriesPayload {
		// 等待侧：tid 兼作对端 hello 载荷（控制段携带 cs 意图）。
		helloPayload := p2p.HelloPayloadFromString(topicSalt)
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
	var relayConn *p2p.RelayPacketConn
	socks5UDPClient, err := CreateSocks5UDPClient(opts.RelayConfig)
	if err != nil {
		opts.reportStatus(reportSessionID, fmt.Sprintf("error: socks5: %v", err), opts.Network, "", "")
		return nil, fmt.Errorf("prepare socks5 UDP client failed: %v", err)
	} else if socks5UDPClient != nil {
		relayConn = &p2p.RelayPacketConn{
			PacketConn: socks5UDPClient,
		}
		if opts.FallbackRelay {
			relayConn.FallbackMode = true
		}
	}

	// sessionKey+topicSalt 组成仅与对端共享的 MQTT topic。
	p2pOptions := p2p.EasyP2PMPOptions{}
	p2pOptions.Bind = opts.LocalBind
	p2pOptions.RelayConn = relayConn
	p2pOptions.LogWriter = opts.LogWriter
	p2pOptions.Signal = signal
	connInfo, err := p2p.Easy_P2P_MPWithOptions(
		ctx,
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
	if connInfo.RelayUsed {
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
		if ep := socks5UDPAssociateEndpoint(rawconn); ep != nil {
			proxyRemoteAddr = ep.String()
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
	return nconn, nil
}

// p2pSecureNegotiation 按决策好的密码套件在穿透连接上叠加安全协商层：
// 套件意图在此组装、经 secure.NegotiationIntent.ApplyTo 落地（矩阵唯一
// 来源在 secure 侧）；ss/tls 套件在 UDP 上恒叠 KCP，plain 沿用构造期决策。
func p2pSecureNegotiation(opts *P2PSessionOptions, connInfo *p2p.P2PConnInfo, cipherSuite string) (*secure.NegotiatedConn, error) {
	conn := connInfo.Conns[0]
	config := *opts.NegotiationCfg
	isUDP := strings.HasPrefix(conn.LocalAddr().Network(), "udp")

	var intent secure.NegotiationIntent
	intent.IsClient = connInfo.IsClient
	intent.IsUDP = isUDP
	switch cipherSuite {
	case "plain":
		// plain 沿用构造期（preinitNegotiationConfig）的决策：TLS 开关与
		// 密钥材料以快照的套件字段为准，KCP 取构造期旗标。
		intent.UseTLS = strings.HasPrefix(config.SecureLayer, "tls")
		intent.KCP = config.KcpWithUDP
		intent.KeyType = config.KeyType
		intent.Key = config.Key
	case "ss":
		intent.KCP = isUDP
		intent.KeyType = "ECDHE"
		intent.Key = string(connInfo.SharedKey[:])
	case "", "tls":
		intent.UseTLS = true
		intent.TLSLayer = "tls13"
		intent.KCP = isUDP
		intent.KeyType = "PSK"
		intent.Key = opts.SessionKey
	default:
		return nil, fmt.Errorf("unsupported cipher suite: %s", cipherSuite)
	}
	if err := intent.ApplyTo(&config); err != nil {
		return nil, err
	}

	return secure.DoNegotiationContext(opts.Ctx, &config, conn, opts.Logger)
}
