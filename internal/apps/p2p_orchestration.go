package apps

// P2P 编排模块：P2P 会话的完整生命周期——模式选择（常规 / 与 LAN 并发竞速）、
// 候选竞速调度、会合等待（mqtt-wait/mqtt-hello）、中继准备、密码套件决策、
// 安全协商与状态上报。边界形状：小选项结构进（P2PSessionOptions）、
// 协商连接经 HandleConnection 交付宿主应用层、状态与进度经回调 sink 上报。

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
	Topic     string `json:"topic"`     // report session id; legacy field name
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
	Ctx                context.Context
	Network            string
	SessionKey         string
	LocalBind          string
	LocalBindIP        string
	WithLANConcurrency bool // 常规 P2P 与 LAN 发现并发竞速（-p2p-with-lan）
	MultiPath          bool
	WaitRendezvous     bool // mqtt-wait 会合形态
	SendHello          bool // mqtt-hello 会合形态
	HelloPayload       easyp2p.HelloPayload
	UseLAN             bool
	LANPassive         bool
	PlainTransport     bool
	ShadowStream       bool
	UDPTransport       bool
	KCPEnabled         bool // kcp/kcps 任一启用
	AutoPSK            bool
	KeepOpen           bool
	ShowProgress       bool
	RelayConfig        *ProxyClientConfig // 中继回退的 SOCKS5 配置
	FallbackRelay      bool
	NegotiationCfg     *secure.NegotiationConfig
	StatusSink         P2PStatusSink
	Logger             *log.Logger
	LogWriter          io.Writer

	// HandleConnection 把协商连接交付宿主应用层（mux 分发/内置应用/stdio）。
	HandleConnection func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int
	// 以下为宿主运行态回调（进度显示与会话就绪回写）。
	SessionReady     func() bool
	ConnectionCount  func() int32
	MarkSessionReady func()
}

func (o *P2PSessionOptions) kcpTransportEnabled() bool {
	return o.UDPTransport && o.KCPEnabled
}

func (o *P2PSessionOptions) reportStatus(sessionID, status, network, mode, peer string) {
	if o.StatusSink != nil {
		o.StatusSink(sessionID, status, network, mode, peer)
	}
}

func (o *P2PSessionOptions) progressView() progressDisplayView {
	return progressDisplayView{
		LogWriter: o.LogWriter,
		Ready:     o.SessionReady,
		ConnCount: o.ConnectionCount,
	}
}

// newP2PSessionOptions 从会话配置构造编排选项（宿主适配）。
func newP2PSessionOptions(ncconfig *AppNetcatConfig) *P2PSessionOptions {
	// Mux 信道的二进制 IO 预置：与 LAN 并发竞速的被动路径启动前，
	// mux 会话不再保留控制台 IO（原被动路径的运行期改写点）。
	if ncconfig.p2pWithLanMode && ncconfig.useMQTTWait && isEnabledMuxMode(ncconfig) && ncconfig.ConsoleMode {
		ncconfig.ConsoleMode = false
	}
	return &P2PSessionOptions{
		Ctx:                ncconfig.ctx,
		Network:            ncconfig.network,
		SessionKey:         ncconfig.p2pSessionKey,
		LocalBind:          ncconfig.localbind,
		LocalBindIP:        ncconfig.localbindIP,
		WithLANConcurrency: ncconfig.p2pWithLanMode,
		MultiPath:          ncconfig.useMutilPath,
		WaitRendezvous:     ncconfig.useMQTTWait,
		SendHello:          ncconfig.useMQTTHello,
		HelloPayload:       ncconfig.MQTTHelloPayload,
		UseLAN:             ncconfig.useLAN,
		LANPassive:         ncconfig.useLANPassive,
		PlainTransport:     ncconfig.plainTransport,
		ShadowStream:       ncconfig.shadowStream,
		UDPTransport:       ncconfig.udpProtocol,
		KCPEnabled:         ncconfig.kcpEnabled || ncconfig.kcpSEnabled,
		AutoPSK:            ncconfig.autoPSK,
		KeepOpen:           ncconfig.keepOpen,
		ShowProgress:       ncconfig.progressEnabled,
		RelayConfig:        ncconfig.arg_proxyc_Config,
		FallbackRelay:      ncconfig.fallbackRelayMode,
		NegotiationCfg:     ncconfig.connConfig,
		StatusSink:         newP2PReportSink(ncconfig.p2pReportURL, ncconfig.Logger),
		Logger:             ncconfig.Logger,
		LogWriter:          ncconfig.LogWriter,
		HandleConnection: func(console net.Conn, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) int {
			return handleP2PConnection(console, ncconfig, nconn, statsIn, statsOut)
		},
		SessionReady:     func() bool { return ncconfig.sessionReady },
		ConnectionCount:  func() int32 { return atomicLoadConnectionCount(ncconfig) },
		MarkSessionReady: func() { ncconfig.sessionReady = true },
	}
}

// ─── 会话入口与模式分派 ───

// RunP2PSession 建立并维护 P2P 会话：常规、与 LAN 并发竞速（主动/被动）
// 两种形态在此分派；协商连接经 opts.HandleConnection 交付宿主应用层。
func RunP2PSession(console net.Conn, opts *P2PSessionOptions) int {
	if opts.WithLANConcurrency {
		if opts.WaitRendezvous {
			if !opts.KeepOpen {
				opts.Logger.Printf("Passive P2P with LAN mode requires -keep-open\n")
				return 1
			}
			return runP2PSessionAndLanPassive(console, opts)
		}
		return runP2PSessionAndLanActive(console, opts)
	}
	return runP2PSession(console, opts)
}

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

// runP2PSession 建立和维护P2P连接的逻辑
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

			nconn, err := dialP2PMultipath(opts)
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

			if opts.WaitRendezvous || opts.LANPassive {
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
		nconn, err := dialP2PMultipath(opts)
		if err != nil {
			opts.Logger.Printf("P2P failed: %v\n", err)
			return 1
		}
		return opts.HandleConnection(console, nconn, statsIn, statsOut)
	}
}

// ─── 与 LAN 并发竞速：被动形态 ───

type p2pAndLanPassivePathID uint8

const (
	p2pAndLanPassivePublicPath p2pAndLanPassivePathID = iota
	p2pAndLanPassiveLANPath
)

type p2pAndLanPassivePath struct {
	id              p2pAndLanPassivePathID
	opts            *P2PSessionOptions
	quiet           bool
	reportConnected bool
}

func runP2PSessionAndLanPassive(console net.Conn, opts *P2PSessionOptions) int {
	statsIn := termout.NewProgressStats()
	statsOut := termout.NewProgressStats()
	defer startP2PProgress(opts, statsIn, statsOut)()
	opts.Logger.Printf("Parallel LAN discovery enabled (passive mode)\n")

	ctx, cancel := context.WithCancel(opts.Ctx)
	defer cancel()
	publicPath, lanPath := newP2PAndLanPassivePaths(ctx, opts)
	publicCandidate := &pendingP2PCandidate{}

	var sessionReadyOnce sync.Once
	var paths sync.WaitGroup
	paths.Add(2)
	go func() {
		defer paths.Done()
		runP2PAndLanPassivePath(ctx, console, opts, publicPath, statsIn, statsOut, &sessionReadyOnce, publicCandidate)
	}()
	go func() {
		defer paths.Done()
		runP2PAndLanPassivePath(ctx, console, opts, lanPath, statsIn, statsOut, &sessionReadyOnce, publicCandidate)
	}()

	paths.Wait()
	if opts.Ctx.Err() != nil {
		opts.Logger.Printf("P2P stopped\n")
	}
	return 0
}

// deriveLanPathOptions 派生并发竞速下 LAN 路径的选项：脱离信令会合、
// 关闭路径级状态上报与日志（连接级上报仍走宿主 sink），网络收窄为
// 回环 IPv4（tcp4/udp4）。passive 区分被动应答与主动探测。
func deriveLanPathOptions(ctx context.Context, base *P2PSessionOptions, passive bool) *P2PSessionOptions {
	lanOpts := *base
	lanOpts.Ctx = ctx
	lanOpts.WithLANConcurrency = false
	lanOpts.WaitRendezvous = false
	lanOpts.SendHello = false
	lanOpts.UseLAN = true
	lanOpts.LANPassive = passive
	lanOpts.StatusSink = nil
	lanOpts.LogWriter = io.Discard
	lanOpts.Logger = log.New(io.Discard, "", 0)
	if lanOpts.UDPTransport {
		lanOpts.Network = "udp4"
	} else {
		lanOpts.Network = "tcp4"
	}
	return &lanOpts
}

// derivePublicPathOptions 派生并发竞速下公网路径的选项：仅保留信令形态。
func derivePublicPathOptions(ctx context.Context, base *P2PSessionOptions) *P2PSessionOptions {
	publicOpts := *base
	publicOpts.Ctx = ctx
	publicOpts.WithLANConcurrency = false
	publicOpts.UseLAN = false
	publicOpts.LANPassive = false
	return &publicOpts
}

func newP2PAndLanPassivePaths(ctx context.Context, base *P2PSessionOptions) (p2pAndLanPassivePath, p2pAndLanPassivePath) {
	return p2pAndLanPassivePath{
			id:   p2pAndLanPassivePublicPath,
			opts: derivePublicPathOptions(ctx, base),
		}, p2pAndLanPassivePath{
			id:              p2pAndLanPassiveLANPath,
			opts:            deriveLanPathOptions(ctx, base, true),
			quiet:           true,
			reportConnected: true,
		}
}

func runP2PAndLanPassivePath(
	ctx context.Context,
	console net.Conn,
	opts *P2PSessionOptions,
	path p2pAndLanPassivePath,
	statsIn *termout.ProgressStats,
	statsOut *termout.ProgressStats,
	sessionReadyOnce *sync.Once,
	publicCandidate *pendingP2PCandidate,
) {
	for ctx.Err() == nil {
		var nconn *secure.NegotiatedConn
		var err error
		if path.id == p2pAndLanPassivePublicPath {
			nconn, err = dialP2PWithCandidateControl(path.opts, publicCandidate)
		} else {
			nconn, err = dialP2P(path.opts)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errP2PCandidateSuperseded) {
				continue
			}
			if !path.quiet {
				opts.Logger.Printf("P2P failed: %v\n", err)
				opts.Logger.Printf("Will retry in 10 seconds...\n")
			}
			if err := netx.WaitContext(ctx, 10*time.Second); err != nil {
				return
			}
			continue
		}
		publicCandidateCanceled := false
		if path.id == p2pAndLanPassiveLANPath {
			publicCandidateCanceled = publicCandidate.cancelCurrent(errP2PCandidateSuperseded)
		}

		sessionReadyOnce.Do(func() {
			statsIn.ResetStart()
			statsOut.ResetStart()
			opts.MarkSessionReady()
		})

		if path.reportConnected {
			reportSessionID := newP2PReportSessionID()
			network := nconn.LocalAddr().Network()
			peer := nconn.RemoteAddr().String()
			opts.Logger.Printf("Connected to: %s (LAN)\n", peer)
			if publicCandidateCanceled {
				opts.Logger.Printf("Pending MQTT P2P candidate canceled (LAN path connected)\n")
			}
			opts.reportStatus(reportSessionID, "connected", network, "LAN", peer)
			nconn.AddOnClose(func() {
				opts.reportStatus(reportSessionID, "disconnected", network, "LAN", peer)
			})
		}

		go func(c *secure.NegotiatedConn) {
			addr := c.RemoteAddr().String()
			opts.HandleConnection(console, c, statsIn, statsOut)
			if path.reportConnected {
				opts.Logger.Printf("Disconnected from: %s (LAN)\n", addr)
			} else {
				opts.Logger.Printf("Disconnected from: %s\n", addr)
			}
		}(nconn)

		if err := netx.WaitContext(ctx, 2*time.Second); err != nil {
			return
		}
	}
}

// ─── 与 LAN 并发竞速：主动形态 ───

type p2pAndLanActivePathID uint8

const (
	p2pAndLanActivePublicPath p2pAndLanActivePathID = iota
	p2pAndLanActiveLANPath
)

type p2pAndLanActivePath struct {
	id    p2pAndLanActivePathID
	opts  *P2PSessionOptions
	quiet bool
}

type p2pAndLanActiveResult struct {
	path p2pAndLanActivePath
	conn *secure.NegotiatedConn
	err  error
}

type p2pAndLanActiveWinner struct {
	path   p2pAndLanActivePath
	conn   *secure.NegotiatedConn
	cancel context.CancelFunc
}

type p2pConnectFunc func(*P2PSessionOptions) (*secure.NegotiatedConn, error)

func runP2PSessionAndLanActive(console net.Conn, opts *P2PSessionOptions) int {
	statsIn := termout.NewProgressStats()
	statsOut := termout.NewProgressStats()
	defer startP2PProgress(opts, statsIn, statsOut)()
	opts.Logger.Printf("Parallel LAN discovery enabled (active mode)\n")

	for {
		winner, err := establishP2PAndLANActiveConnection(opts, opts.KeepOpen, dialP2P)
		if err != nil {
			if opts.Ctx.Err() != nil {
				opts.Logger.Printf("P2P stopped\n")
				return 0
			}
			opts.Logger.Printf("P2P with LAN failed: %v\n", err)
			return 1
		}

		peer := winner.conn.RemoteAddr().String()
		network := winner.conn.LocalAddr().Network()
		lanWinner := winner.path.id == p2pAndLanActiveLANPath
		reportSessionID := ""
		if lanWinner {
			reportSessionID = newP2PReportSessionID()
			opts.Logger.Printf("Connected to: %s (LAN)\n", peer)
			opts.reportStatus(reportSessionID, "connected", network, "LAN", peer)
		}

		result := opts.HandleConnection(console, winner.conn, statsIn, statsOut)
		winner.cancel()
		if lanWinner {
			opts.Logger.Printf("Disconnected from: %s (LAN)\n", peer)
			opts.reportStatus(reportSessionID, "disconnected", network, "LAN", peer)
		} else {
			opts.Logger.Printf("Disconnected from: %s\n", peer)
		}

		if !opts.KeepOpen {
			return result
		}
		if err := netx.WaitContext(opts.Ctx, 2*time.Second); err != nil {
			opts.Logger.Printf("P2P stopped\n")
			return 0
		}
	}
}

func establishP2PAndLANActiveConnection(
	opts *P2PSessionOptions,
	retry bool,
	connect p2pConnectFunc,
) (p2pAndLanActiveWinner, error) {
	publicCtx, cancelPublicCause := context.WithCancelCause(opts.Ctx)
	cancelPublic := func() {
		cancelPublicCause(nil)
	}
	lanCtx, cancelLAN := context.WithCancel(opts.Ctx)
	publicPath, lanPath := newP2PAndLanActivePaths(publicCtx, lanCtx, opts)

	// A candidate changes ownership only when this unbuffered handoff completes.
	// Late candidates remain in their worker and are closed when that path loses.
	results := make(chan p2pAndLanActiveResult)
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		runP2PAndLanActivePath(publicCtx, opts, publicPath, retry, connect, results)
	}()
	go func() {
		defer workers.Done()
		runP2PAndLanActivePath(lanCtx, opts, lanPath, retry, connect, results)
	}()

	failures := make([]error, 0, 2)
	for len(failures) < 2 {
		select {
		case <-opts.Ctx.Done():
			cancelPublic()
			cancelLAN()
			workers.Wait()
			return p2pAndLanActiveWinner{}, opts.Ctx.Err()
		case result := <-results:
			if result.err != nil {
				failures = append(failures, result.err)
				continue
			}
			if opts.Ctx.Err() != nil {
				_ = result.conn.Close()
				cancelPublic()
				cancelLAN()
				workers.Wait()
				return p2pAndLanActiveWinner{}, opts.Ctx.Err()
			}

			winnerCancel := cancelPublic
			if result.path.id == p2pAndLanActivePublicPath {
				cancelLAN()
			} else {
				cancelPublicCause(errP2PCandidateSuperseded)
				winnerCancel = cancelLAN
			}
			workers.Wait()
			return p2pAndLanActiveWinner{
				path:   result.path,
				conn:   result.conn,
				cancel: winnerCancel,
			}, nil
		}
	}

	cancelPublic()
	cancelLAN()
	workers.Wait()
	return p2pAndLanActiveWinner{}, errors.Join(failures...)
}

func newP2PAndLanActivePaths(
	publicCtx context.Context,
	lanCtx context.Context,
	base *P2PSessionOptions,
) (p2pAndLanActivePath, p2pAndLanActivePath) {
	return p2pAndLanActivePath{
			id:   p2pAndLanActivePublicPath,
			opts: derivePublicPathOptions(publicCtx, base),
		}, p2pAndLanActivePath{
			id:    p2pAndLanActiveLANPath,
			opts:  deriveLanPathOptions(lanCtx, base, false),
			quiet: true,
		}
}

func runP2PAndLanActivePath(
	ctx context.Context,
	opts *P2PSessionOptions,
	path p2pAndLanActivePath,
	retry bool,
	connect p2pConnectFunc,
	results chan<- p2pAndLanActiveResult,
) {
	for ctx.Err() == nil {
		nconn, err := connect(path.opts)
		if err == nil && nconn == nil {
			err = fmt.Errorf("P2P path returned an empty connection")
		}
		if err == nil {
			if ctx.Err() != nil {
				_ = nconn.Close()
				return
			}
			select {
			case results <- p2pAndLanActiveResult{path: path, conn: nconn}:
			case <-ctx.Done():
				_ = nconn.Close()
			}
			return
		}

		if ctx.Err() != nil {
			return
		}
		if !retry {
			select {
			case results <- p2pAndLanActiveResult{path: path, err: err}:
			case <-ctx.Done():
			}
			return
		}
		if !path.quiet {
			opts.Logger.Printf("P2P failed: %v\n", err)
			opts.Logger.Printf("Will retry in 10 seconds...\n")
		}
		if err := netx.WaitContext(ctx, 10*time.Second); err != nil {
			return
		}
	}
}

// ─── 拨号链路：会合等待 → 中继准备 → 候选竞速 → 安全协商 ───

// ensureSignalingReady 会合形态的信令准备（mqtt-wait 等待 / mqtt-hello 打招呼），
// 返回对端 salt（用于派生单对 topic）与信令会话。
func ensureSignalingReady(opts *P2PSessionOptions, reportSessionID string) (string, *easyp2p.MQTTSignalSession, error) {
	var err error
	var salt string
	var signal *easyp2p.MQTTSignalSession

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

func p2pCandidateHasGuaranteedHandshakeBoundary(opts *P2PSessionOptions, cipherSuite string) bool {
	switch cipherSuite {
	case "", "tls":
		// The selected transport will use TLS over TCP or DTLS over UDP.
		return true
	case "ss":
		// Forced UDP guarantees KCP; automatic transport may choose handshake-free TCP.
		return opts.UDPTransport
	case "plain":
		// Plain P2P normally has no handshake, but honor an explicitly enabled KCP layer.
		return opts.kcpTransportEnabled()
	default:
		return false
	}
}

func reportP2PDialError(opts *P2PSessionOptions, ctx context.Context, reportSessionID string, err error) error {
	if errors.Is(err, errP2PCandidateSuperseded) || errors.Is(context.Cause(ctx), errP2PCandidateSuperseded) {
		return errP2PCandidateSuperseded
	}
	opts.reportStatus(reportSessionID, fmt.Sprintf("error:%v", err), opts.Network, "", "")
	return err
}

func rejectSupersededP2PConnection(ctx context.Context, nconn *secure.NegotiatedConn) error {
	if !errors.Is(context.Cause(ctx), errP2PCandidateSuperseded) {
		return nil
	}
	if nconn != nil {
		_ = nconn.Close()
	}
	return errP2PCandidateSuperseded
}

func dialP2P(opts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
	return dialP2PWithCandidateControl(opts, nil)
}

func dialP2PWithCandidateControl(opts *P2PSessionOptions, candidate *pendingP2PCandidate) (*secure.NegotiatedConn, error) {
	reportSessionID := newP2PReportSessionID()
	//使用其他客户端push过来的salt，构建一个仅和对端单独共享的topic，避免P2P交换地址时有多个端点在一起错乱发生

	topicSalt, mqttSignalSession, err := ensureSignalingReady(opts, reportSessionID)
	if err != nil {
		return nil, reportP2PDialError(opts, opts.Ctx, reportSessionID, err)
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
			case "ss", "tls":
				cipherSuite = cs
			default:
				return nil, fmt.Errorf("unsupported cipher suite from hello payload: %s", cs)
			}
		}
	}

	p2pCtx := opts.Ctx
	p2pOptions := easyp2p.EasyP2PMPOptions{}
	var candidateToken uint64
	candidateControlled := candidate != nil && !opts.UseLAN
	extendCandidateWindow := candidateControlled && p2pCandidateHasGuaranteedHandshakeBoundary(opts, cipherSuite)
	candidateOwnsPath := !candidateControlled
	if candidateControlled {
		candidateCtx, cancelCandidate := context.WithCancelCause(opts.Ctx)
		candidateToken = candidate.arm(cancelCandidate)
		p2pCtx = candidateCtx
		if !extendCandidateWindow {
			p2pOptions.OnAddressExchangeDone = func() {
				candidateOwnsPath = candidate.disarm(candidateToken)
			}
		}
		defer func() {
			candidate.disarm(candidateToken)
			cancelCandidate(nil)
		}()
	}

	var connInfo *easyp2p.P2PConnInfo
	statusMode := ""
	if opts.UseLAN {
		// ─── LAN 模式分支 ───
		opts.reportStatus(reportSessionID, "discovering", opts.Network, "", "")

		transportPref := easyp2p.LANTransportFromConfig(opts.UDPTransport)
		if opts.LANPassive {
			connInfo, err = easyp2p.Easy_P2P_LAN_Passive(opts.Ctx, opts.SessionKey+topicSalt, transportPref, 90*time.Second, opts.LogWriter)
		} else {
			connInfo, err = easyp2p.Easy_P2P_LAN(opts.Ctx, opts.SessionKey+topicSalt, transportPref, 90*time.Second, opts.LogWriter)
		}
		if err != nil {
			opts.reportStatus(reportSessionID, fmt.Sprintf("error:%v", err), opts.Network, "", "")
			return nil, err
		}
		statusMode = "LAN"
	} else {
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

		//sessionKey+topicSalt组合成和对端单独共享的mqtt topic
		p2pOptions.Bind = opts.LocalBind
		p2pOptions.RelayConn = relayConn
		p2pOptions.LogWriter = opts.LogWriter
		p2pOptions.Signal = mqttSignalSession
		connInfo, err = easyp2p.Easy_P2P_MPWithOptions(
			p2pCtx,
			opts.Network,
			opts.SessionKey+topicSalt,
			p2pOptions,
		)
		if err != nil {
			if relayConn != nil {
				relayConn.Close()
			}
			return nil, reportP2PDialError(opts, p2pCtx, reportSessionID, err)
		}
		if extendCandidateWindow {
			candidateOwnsPath = candidate.disarm(candidateToken)
		}
		if !candidateOwnsPath {
			for _, conn := range connInfo.Conns {
				if conn != nil {
					_ = conn.Close()
				}
			}
			if relayConn != nil {
				_ = relayConn.Close()
			}
			return nil, errP2PCandidateSuperseded
		}
		if !connInfo.RelayUsed && relayConn != nil {
			relayConn.Close()
		}
		statusMode = "P2P"
		if connInfo.RelayMode {
			statusMode = "Relay"
		}
	}

	statusNetwork := strings.Join(connInfo.NetworksUsed, "+")
	opts.reportStatus(reportSessionID, "negotiating", statusNetwork, statusMode, connInfo.PeerAddress)

	rawconn := connInfo.Conns[0]
	nconn, err := p2pSecureNegotiation(opts, connInfo, cipherSuite, opts.UseLAN)
	if err != nil {
		rawconn.Close()
		return nil, reportP2PDialError(opts, opts.Ctx, reportSessionID, err)
	}
	if err := rejectSupersededP2PConnection(opts.Ctx, nconn); err != nil {
		return nil, err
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
func p2pSecureNegotiation(opts *P2PSessionOptions, connInfo *easyp2p.P2PConnInfo, cipherSuite string, lanMode bool) (*secure.NegotiatedConn, error) {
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
			if lanMode {
				config.KeyType = "PSK"
			} else {
				config.KeyType = "ECDHE"
			}
		}
	case "ss":
		config.Key = string(connInfo.SharedKey[:])
		if lanMode {
			config.KeyType = "PSK"
		} else {
			config.KeyType = "ECDHE"
		}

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

func dialP2PMultipath(opts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
	if !opts.MultiPath {
		return dialP2P(opts)
	}
	//建立多个连接，例如包含UDP TCP TCP6几个会话，然后封装为哪个协议快用哪个，规避Qos
	return nil, fmt.Errorf("multipath not implemented yet")
}
