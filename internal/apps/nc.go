package apps

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	//_ "net/http/pprof"

	"github.com/mdp/qrterminal/v3"
	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/p2p"
	"github.com/threatexpert/gonc/v3/p2p/netx"
	"github.com/threatexpert/gonc/v3/p2p/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// AppNetcatConfig 是一次会话的完整配置（原跨包可变全局量在去全局化后
// 全部收进此结构，每会话各持一份、并行会话互不渗透）。由结构化构造器
// （NewP2PConfig 等）组装，经 RunParsed 进入执行管线。
type AppNetcatConfig struct {
	ConsoleMode bool // 以本进程 stdin/stdout 为对端 IO（RunParsed 置位）
	Logger      *log.Logger
	LogWriter   io.Writer
	runtime     *sessionRuntime // 运行期状态（就绪/计数/stdin 探针，票 06 出仓）

	ctx context.Context

	network, host, port, p2pSessionKey string // 目标网络/地址与 P2P 会话密钥
	connConfig                         *secure.NegotiationConfig

	// 链路隧道应用席位（:mux linkagent / :mux link）：构造器结构化选中
	// （spawnMuxApp / spawnS5SApp），运行期经 spawnBuiltinApp 以替身 IO 启动。
	runAppSpawn       func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats)
	runAppConfig      any
	arg_proxyc_Config *ProxyClientConfig
	arg_proxyc_Client *ProxyClient // 预构建的代理客户端（用于链式代理）
	fallbackRelayMode bool

	accessControl *acl.ACL

	proxyAddr            string
	proxyAddr2           string
	tlsEnabled           bool
	tlsServerMode        bool
	tlsECCertEnabled     bool
	tlsSNI               string
	presharedKey         string
	showQRCode           bool
	shadowStream         bool
	listenMode           bool
	udpProtocol          bool
	kcpEnabled           bool
	localbind            string
	localbindIP          string
	linkagentConcurrency int // 等待侧同时接纳的对端数上限（<=0 用默认 16）
	progressEnabled      bool
	keepOpen             bool
	stunSrv              string
	stunServers          []string // 服务器清单解析产物（每会话）
	mqttServers          string
	mqttBrokerServers    []string // 服务器清单解析产物（每会话）
	autoP2P              string
	useMQTTWait          bool
	useMQTTHello         bool
	MQTTHelloPayload     p2p.HelloPayload
	useIPv4              bool
	useIPv6              bool
	appMuxLinkAgent      bool
	runAppLink           string
	fileACL              string
	plainTransport       bool
	p2pReportURL         string
	// natCheckMode 功能模块形态（NAT 检测）：非连接会话，RunParsed 直派
	// runNATChecker——历史版本曾用 []string+switch 的字符串注册表，单模块
	// 下属假想面，已退役。
	natCheckMode    bool
	verbose         bool
	verboseWithTime bool
}

// AppExitError 携带进程退出码的错误：RunParsed 的返回值经它传给
// cli.Execute 解包。
type AppExitError struct {
	Code int
	Err  error
}

func (e *AppExitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

func (e *AppExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// AppExitCode 从错误链解出退出码（非 AppExitError 时返回 false）。
func AppExitCode(err error) (int, bool) {
	var exitErr *AppExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code, true
	}
	return 0, false
}

// RunParsed 以解析好的配置运行主执行管线，是 cobra 子命令的执行路径：
// 功能模块（nat-check）→ 按 P2P/监听/拨号三形态分派。
func RunParsed(console net.Conn, config *AppNetcatConfig) int {
	config.ConsoleMode = true
	ensureSignalHandler()
	startPprofFromEnv(config)
	defer console.Close()
	if config.natCheckMode {
		return runNATChecker(console, config)
	}

	if config.p2pSessionKey != "" {
		// P2P 编排（上报、会合、中继、密码套件、安全协商）整体
		// 收敛在 p2p_orchestration.go；此处只做模式分派。
		return runP2PSession(console, newP2PSessionOptions(config))
	} else {
		if config.listenMode {
			return runListenMode(console, config, config.network, config.host, config.port)
		}
		return runDialMode(console, config, config.network, config.host, config.port)
	}
}

var pprofOnce sync.Once

// startPprofFromEnv 按 PPROF_DEBUG 环境变量起 pprof 服务（调试用途）。
func startPprofFromEnv(config *AppNetcatConfig) {
	// 真要开启pprof要去掉上面import里注释掉的 _ "net/http/pprof"
	debugPort := os.Getenv("PPROF_DEBUG")
	if debugPort != "" {
		pprofOnce.Do(func() {
			go func() {
				addr := "127.0.0.1:" + debugPort
				config.Logger.Printf("pprof enabled on http://%s/debug/pprof/", addr)
				if err := http.ListenAndServe(addr, nil); err != nil {
					config.Logger.Printf("pprof server stopped: %v", err)
				}
			}()
			time.Sleep(1 * time.Second)
		})
	}
}

// spawnBuiltinApp 为选中的内置应用（:mux/:s5s）建立替身输入输出并启动
// 其分发入口。返回的 PipeConn 由调用方在连接结束时 Close。
func spawnBuiltinApp(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) (*netx.PipeConn, error) {
	if ncconfig.runAppSpawn == nil {
		return nil, fmt.Errorf("no builtin app selected")
	}
	if ncconfig.runAppConfig == nil {
		return nil, fmt.Errorf("builtin app config not initialized")
	}
	pipeConn := netx.NewPipeConn(nconn)
	go ncconfig.runAppSpawn(ncconfig, nconn, pipeConn, statsIn, statsOut)
	return pipeConn, nil
}

// firstInit 解析服务器清单：MQTT broker 与 STUN 列表（支持逗号分隔、
// '@文件' 与 URL 拉取）解析产物收进每会话配置。
func firstInit(ncconfig *AppNetcatConfig) error {
	// 服务器列表解析值复制进每会话配置（不再写包级全局量）。
	ncconfig.mqttBrokerServers = parseMultiItems(ncconfig.mqttServers, true)

	if ncconfig.stunSrv != "" {
		if strings.HasPrefix(ncconfig.stunSrv, "http://") || strings.HasPrefix(ncconfig.stunSrv, "https://") {
			// 支持通过 URL 获取配置，设置 10 秒超时避免阻塞初始化
			client := &http.Client{Timeout: 10 * time.Second}
			resp, err := client.Get(ncconfig.stunSrv)
			if err != nil {
				return fmt.Errorf("fetch stun server list from URL failed: %w", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("fetch stun server list returned bad status: %s", resp.Status)
			}

			data, err := io.ReadAll(resp.Body)
			if err != nil {
				return fmt.Errorf("read stun server response body failed: %w", err)
			}

			// 兼容处理 Windows (\r\n) 和 Linux (\n) 的换行符
			cleanData := strings.ReplaceAll(string(data), "\r\n", "\n")
			lines := strings.Split(cleanData, "\n")
			ncconfig.stunSrv = strings.Join(lines, ",")

		} else if strings.HasPrefix(ncconfig.stunSrv, "@") {
			// 原有的本地文件读取逻辑
			data, err := os.ReadFile(strings.TrimPrefix(ncconfig.stunSrv, "@"))
			if err != nil {
				return fmt.Errorf("read stun server file failed: %w", err)
			}

			// 同样兼容一下换行符
			cleanData := strings.ReplaceAll(string(data), "\r\n", "\n")
			lines := strings.Split(cleanData, "\n")
			ncconfig.stunSrv = strings.Join(lines, ",")
		}
	}

	ncconfig.stunServers = parseMultiItems(ncconfig.stunSrv, true)
	return nil
}

// GoncDefaultSessionSettings 返回 gonc 侧的每会话服务器清单：p2p 库的
// 中立公共默认 + gonc 自有公共设施（mqtt.gonc.cc / stun.gonc.cc）。库
// 独立成 module 后不持品牌默认（零 gonc 依赖），品牌设施归 gonc 应用层
// 决定——CLI 旗标默认值与会话设置均以此为准，行为与库内默认时代一致。
func GoncDefaultSessionSettings() *p2p.SessionSettings {
	settings := p2p.DefaultSessionSettings()
	settings.MQTTBrokerServers = append(settings.MQTTBrokerServers,
		"tcp://guest:guest@mqtt.gonc.cc:1883")
	settings.STUNServers = append(settings.STUNServers, "stun.gonc.cc:3478")
	return settings
}

// p2pSettings 把每会话的服务器列表打包为 P2P 库的会话设置；
// 其余旋钮继承库默认值，避免部分构造把默认值零化。
func (ncconfig *AppNetcatConfig) p2pSettings() *p2p.SessionSettings {
	settings := GoncDefaultSessionSettings()
	settings.MQTTBrokerServers = ncconfig.mqttBrokerServers
	settings.STUNServers = ncconfig.stunServers
	return settings
}

// isAppModeRequiredKeepOpen 报告该应用形态是否隐含常驻（keep-open）。
func isAppModeRequiredKeepOpen(ncconfig *AppNetcatConfig) bool {
	return ncconfig.appMuxLinkAgent || ncconfig.runAppLink != ""
}

// printPassphraseQRCode 在终端以二维码打印口令。
func printPassphraseQRCode(w io.Writer, title, passphrase string) {
	if strings.TrimSpace(passphrase) == "" {
		return
	}
	fmt.Fprintln(w)
	if title != "" {
		fmt.Fprintln(w, title)
	}
	qrterminal.GenerateWithConfig(passphrase, qrterminal.Config{
		Level:     qrterminal.L,
		Writer:    w,
		BlackChar: qrterminal.BLACK,
		WhiteChar: qrterminal.WHITE,
		QuietZone: 2,
	})
	fmt.Fprintf(w, "Passphrase: %s\n\n", passphrase)
}

// configureSecurity 落地安全材料：PSK 生成（"." 即生成打印后退出）、
// '@文件' 读取与 ACL 装载。
func configureSecurity(ncconfig *AppNetcatConfig) error {
	var err error
	if ncconfig.presharedKey == "." {
		ncconfig.presharedKey, err = secure.GenerateSecureRandomString(22)
		if err != nil {
			return fmt.Errorf("generate PSK failed: %w", err)
		}
		if ncconfig.showQRCode {
			printPassphraseQRCode(os.Stderr, "Generated passphrase QR:", ncconfig.presharedKey)
		}
		fmt.Fprintf(os.Stdout, "%s\n", ncconfig.presharedKey)
		return &AppExitError{Code: 0}
	}
	if ncconfig.presharedKey != "" {
		if strings.HasPrefix(ncconfig.presharedKey, "@") {
			ncconfig.presharedKey, err = secure.ReadPSKFile(ncconfig.presharedKey)
			if err != nil {
				return fmt.Errorf("error reading PSK file: %w", err)
			}
		}
	}

	var aclData *acl.ACL
	if ncconfig.fileACL != "" {
		aclData, err = acl.LoadACL(ncconfig.fileACL)
		if err != nil {
			return fmt.Errorf("failed to load ACL file: %w", err)
		}
	}
	ncconfig.accessControl = aclData
	return nil
}

// runListenMode 在监听模式下启动服务器
func runListenMode(console net.Conn, ncconfig *AppNetcatConfig, network, host, port string) int {
	if !hasProxyConfig(ncconfig) {
		if port == "0" {
			portInt, err := p2p.GetFreePort()
			if err != nil {
				ncconfig.Logger.Printf("Get Free Port: %v\n", err)
				return 1
			}
			port = strconv.Itoa(portInt)
		}
	}
	if ncconfig.udpProtocol {
		return startUDPListener(console, ncconfig, network, host, port)
	} else {
		return startTCPListener(console, ncconfig, network, host, port)
	}
}

// startUDPListener 启动UDP监听器并处理传入会话
func startUDPListener(console net.Conn, ncconfig *AppNetcatConfig, network, host, port string) int {
	listenAddr := net.JoinHostPort(host, port)
	addr, err := net.ResolveUDPAddr(network, listenAddr)
	if err != nil {
		ncconfig.Logger.Printf("Error resolving UDP address: %v\n", err)
		return 1
	}

	uconn, err := net.ListenUDP(network, addr)
	if err != nil {
		ncconfig.Logger.Printf("Error listening on UDP address: %v\n", err)
		return 1
	}
	defer uconn.Close()
	uconn.SetReadBuffer(512 * 1024)
	uconn.SetWriteBuffer(512 * 1024)
	ncconfig.Logger.Printf("Listening %s on %s\n", uconn.LocalAddr().Network(), uconn.LocalAddr().String())

	logDiscard := termout.NewLog(io.Discard, "[UDPSession] ")
	usessListener, err := netx.NewUDPSessionListener(uconn, 65535, logDiscard)
	if err != nil {
		ncconfig.Logger.Printf("Error NewUDPSessionListener: %v\n", err)
		return 1
	}
	defer usessListener.Close()

	if ncconfig.keepOpen {
		stats_in := termout.NewProgressStats()
		stats_out := termout.NewProgressStats()
		defer startSessionProgress(ncconfig, stats_in, stats_out)()
		for {
			newSess, err := usessListener.Accept()
			if err != nil {
				if err == net.ErrClosed {
					ncconfig.Logger.Printf("UDPSessionListener accept failed: %v\n", err)
					return 1
				}
				continue
			}
			if !ncconfig.accessControl.InboundAllowed(newSess.RemoteAddr()) {
				ncconfig.Logger.Printf("ACL refused: %s\n", newSess.RemoteAddr())
				newSess.Close()
				continue
			}
			go func(c net.Conn) {
				raddr := c.RemoteAddr().String()
				ncconfig.Logger.Printf("UDP session established from %s\n", raddr)
				handleConnection(console, ncconfig, ncconfig.connConfig, c, stats_in, stats_out)
				ncconfig.Logger.Printf("UDP session disconnected from %s\n", raddr)
			}(newSess)
		}
	} else {
		newSess, err := usessListener.Accept()
		if err != nil {
			ncconfig.Logger.Printf("UDPSessionListener accept failed: %v\n", err)
			return 1
		}
		if !ncconfig.accessControl.InboundAllowed(newSess.RemoteAddr()) {
			ncconfig.Logger.Printf("ACL refused: %s\n", newSess.RemoteAddr())
			newSess.Close()
			return 1
		}
		ncconfig.Logger.Printf("UDP session established from %s\n", newSess.RemoteAddr().String())
		return handleSingleConnection(console, ncconfig, newSess)
	}
}

// retrySocks5Bind 经代理发起 SOCKS5 BIND 监听，失败按指数退避重试
// （keep-open 形态持续重试，上限 60 秒间隔）。
func retrySocks5Bind(ncconfig *AppNetcatConfig, proxyClient *ProxyClient, network, listenAddr string) (net.Listener, error) {
	retryDelay := 5 * time.Second
	maxDelay := 60 * time.Second

	var listener net.Listener
	var err error

	for {
		ncconfig.Logger.Printf("Attempting SOCKS5 BIND on proxy at %s...\n", listenAddr)
		listener, err = proxyClient.Dialer.Listen(network, listenAddr)
		if err == nil {
			ncconfig.Logger.Printf("SOCKS5 BIND listening on %s", listenAddr)
			return listener, nil
		}

		ncconfig.Logger.Printf("SOCKS5 BIND failed on %s: %v", listenAddr, err)
		if !ncconfig.keepOpen {
			return nil, err
		}
		ncconfig.Logger.Printf("Retrying in %s...", retryDelay)
		time.Sleep(retryDelay)

		// 指数退避，最多不超过 maxDelay
		retryDelay *= 2
		if retryDelay > maxDelay {
			retryDelay = maxDelay
		}
	}
}

// startTCPListener 启动TCP/Unix监听器并处理传入连接
func startTCPListener(console net.Conn, ncconfig *AppNetcatConfig, network, host, port string) int {
	listenAddr := net.JoinHostPort(host, port)

	var listener net.Listener
	var err error
	socks5BindMode := false
	proxyClient, err := getProxyClient(ncconfig)
	if err != nil {
		ncconfig.Logger.Printf("Error create proxy client: %v\n", err)
		return 1
	}
	if proxyClient.SupportBIND() {
		socks5BindMode = true
		listener, err = retrySocks5Bind(ncconfig, proxyClient, network, listenAddr)
		if err != nil {
			return 1
		}
	} else {
		lc := net.ListenConfig{}
		listener, err = lc.Listen(context.Background(), network, listenAddr)
		if err != nil {
			ncconfig.Logger.Printf("Error listening on %s: %v\n", listenAddr, err)
			return 1
		}
		defer listener.Close()
	}

	ncconfig.Logger.Printf("Listening %s on %s\n", listener.Addr().Network(), listener.Addr().String())
	if port == "0" {
		//记下成功绑定的端口，keepOpen的话，如果需要重新监听就继续用这个端口
		listenAddr = listener.Addr().String()
	}

	if ncconfig.keepOpen {
		stats_in := termout.NewProgressStats()
		stats_out := termout.NewProgressStats()
		defer startSessionProgress(ncconfig, stats_in, stats_out)()
		for {
			conn, err := listener.Accept()
			if err != nil {
				ncconfig.Logger.Printf("Error accepting connection: %v\n", err)
				if socks5BindMode {
					listener.Close()
					listener, err = retrySocks5Bind(ncconfig, proxyClient, network, listenAddr)
					if err != nil {
						return 1
					}
					continue
				} else {
					time.Sleep(1 * time.Second)
					continue
				}
			}
			if !ncconfig.accessControl.InboundAllowed(conn.RemoteAddr()) {
				ncconfig.Logger.Printf("ACL refused: %s\n", conn.RemoteAddr())
				conn.Close()
				continue
			}
			go func(c net.Conn) {
				addr := c.RemoteAddr().String()
				ncconfig.Logger.Printf("Connected from: %s\n", addr)
				handleConnection(console, ncconfig, ncconfig.connConfig, c, stats_in, stats_out)
				ncconfig.Logger.Printf("Disconnected from: %s\n", addr)
			}(conn)
			if socks5BindMode {
				if listener != nil {
					listener.Close()
				}
				listener, err = retrySocks5Bind(ncconfig, proxyClient, network, listenAddr)
				if err != nil {
					return 1
				}
			}
		}
	} else {
		conn, err := listener.Accept()
		listener.Close()
		if err != nil {
			ncconfig.Logger.Printf("Error accepting connection: %v\n", err)
			return 1
		}

		if !ncconfig.accessControl.InboundAllowed(conn.RemoteAddr()) {
			ncconfig.Logger.Printf("ACL refused: %s\n", conn.RemoteAddr())
			conn.Close()
			return 1
		}
		ncconfig.Logger.Printf("Connected from: %s\n", conn.RemoteAddr().String())
		return handleSingleConnection(console, ncconfig, conn)
	}
}

// runDialMode 在主动连接模式下启动客户端
func runDialMode(console net.Conn, ncconfig *AppNetcatConfig, network, host, port string) int {
	proxyClient, err := getProxyClient(ncconfig)
	if err != nil {
		ncconfig.Logger.Printf("Error create proxy client: %v\n", err)
		return 1
	}

	// 历史版本此处曾有 localbind 分支（裸 net.Dialer + 控制钩子、绕过
	// proxyClient）——唯一设 localbind 的构造器（NatCheck/P2P）都被更早
	// 分派走，dial 形态恒空串、分支不可达，已删除；未来若需 dial 期本地
	// 绑定，走 ProxyClientConfig.LocalAddr 既有面。
	conn, err := proxyClient.DialTimeout(network, net.JoinHostPort(host, port), 20*time.Second)
	if err != nil {
		ncconfig.Logger.Printf("Error: %v\n", err)
		return 1
	}

	onTip := ""
	offTip := ""
	remoteTargetAddr := net.JoinHostPort(host, port)
	if strings.HasPrefix(conn.LocalAddr().Network(), "udp") {
		proxyRemoteAddr := ""
		if hasProxyConfig(ncconfig) {
			if ep := socks5UDPAssociateEndpoint(conn); ep != nil {
				proxyRemoteAddr = ep.String()
			}
		}
		if proxyRemoteAddr != "" {
			onTip = fmt.Sprintf("UDP ready for: %s -> %s -> %s", conn.LocalAddr().String(), proxyRemoteAddr, remoteTargetAddr)
			offTip = fmt.Sprintf("UDP closed for: %s -> %s -> %s", conn.LocalAddr().String(), proxyRemoteAddr, remoteTargetAddr)
		} else {
			onTip = fmt.Sprintf("UDP ready for: %s", remoteTargetAddr)
			offTip = fmt.Sprintf("UDP closed for: %s", remoteTargetAddr)
		}
	} else {
		if !hasProxyConfig(ncconfig) {
			onTip = fmt.Sprintf("Connected to: %s", conn.RemoteAddr().String())
			offTip = fmt.Sprintf("Disconnected from: %s", conn.RemoteAddr().String())
		} else {
			onTip = fmt.Sprintf("Connected to: %s -> %s", conn.RemoteAddr().String(), remoteTargetAddr)
			offTip = fmt.Sprintf("Disconnected from: %s -> %s", conn.RemoteAddr().String(), remoteTargetAddr)
		}
	}

	ncconfig.Logger.Printf("%s\n", onTip)
	if ncconfig.verboseWithTime {
		defer ncconfig.Logger.Printf("%s\n", offTip)
	}

	return handleSingleConnection(console, ncconfig, conn)
}

// initTLS 生成 TLS 证书：按 EC 开关（可由 PSK 派生）生成；
// 服务端形态强制持有证书。
func initTLS(ncconfig *AppNetcatConfig, genCertForced bool) ([]tls.Certificate, error) {
	var certs []tls.Certificate
	if isTLSEnabled(ncconfig) {
		if ncconfig.listenMode {
			ncconfig.tlsServerMode = true
		}
		if genCertForced || ncconfig.tlsServerMode {
			if !ncconfig.tlsECCertEnabled {
				return nil, fmt.Errorf("EC cert is disabled")
			}
			if ncconfig.presharedKey != "" {
				ncconfig.Logger.Printf("Generating ECDSA(PSK-derived) cert for secure communication...")
			} else {
				ncconfig.Logger.Printf("Generating ECDSA(randomly) cert for secure communication...")
			}
			cert, err := secure.GenerateECDSACertificate(ncconfig.tlsSNI, ncconfig.presharedKey)
			if err != nil {
				return nil, fmt.Errorf("error generating EC certificate: %w", err)
			}
			certs = append(certs, *cert)

			ncconfig.Logger.Printf("Certificate initialization completed.")
		}
	}
	return certs, nil
}

// isTLSEnabled 报告任一 TLS 开关是否启用。
func isTLSEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.tlsServerMode || ncconfig.tlsEnabled
}

// progressLineWriter 是进度渲染的消费面窄 interface（消费方持有）：
// Progressf 由 termout.SwitchableWriter 满足，\r 字节形状协议、节流与
// 擦除补空全部归 termout 拥有。
type progressLineWriter interface {
	Progressf(format string, args ...any)
}

// progressDisplayView 进度显示的宿主视图：进度行写入面、终态输出、
// 会话就绪与连接计数。主调度（监听/直连）与 P2P 编排模块共用同一
// 渲染器，状态源各自适配。
type progressDisplayView struct {
	Progress  progressLineWriter // 秒级进度行；nil（底层非 SwitchableWriter，如测试 io.Discard）则不渲染
	LogWriter io.Writer          // 终态行（普通 \n 日志；与 Progress 同底层，互斥保序）
	Ready     func() bool
	ConnCount func() int32
	// Accepting 等待侧接纳中流水线计数（nil = 非等待侧形态，不渲染该段）。
	Accepting func() int32
}

// asProgressFace 从 writer 提取进度面：SwitchableWriter 直接满足，
// 其余（io.Discard 等）返回 nil——进度行本就不该落到无名终端。
func asProgressFace(w io.Writer) progressLineWriter {
	if pw, ok := w.(progressLineWriter); ok {
		return pw
	}
	return nil
}

// showProgressView 起协程按秒渲染进度行（会话就绪后开始；结束时打印
// 终态统计）。
func showProgressView(v progressDisplayView, statsIn, statsOut *termout.ProgressStats, done chan bool, wg *sync.WaitGroup) {
	wg.Add(1)
	ticker := time.NewTicker(1 * time.Second)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ticker.C:
				if v.Ready() && v.Progress != nil {
					now := time.Now()
					in := statsIn.Stats(now, false)
					out := statsOut.Stats(now, false)
					elapsed := int(now.Sub(statsIn.StartTime()).Seconds())
					h := elapsed / 3600
					m := (elapsed % 3600) / 60
					s := elapsed % 60
					connCount := v.ConnCount()
					// 活动段：多连接计数与（等待侧）接纳中计数，有其一即渲染；
					// 双零（无连接且非接纳中）与旧行为一致——不输出。
					admitting := int32(0)
					if v.Accepting != nil {
						admitting = v.Accepting()
					}
					active := ""
					if connCount > 1 {
						active = fmt.Sprintf(" | %d", connCount)
					}
					if admitting > 0 {
						active += fmt.Sprintf(" | admitting %d", admitting)
					}
					if connCount == 0 && admitting == 0 {
						continue
					}
					if active != "" {
						v.Progress.Progressf(
							"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s%s | %02d:%02d:%02d",
							termout.FormatBytes(in.TotalBytes), in.TotalBytes, termout.FormatBytes(int64(in.SpeedBps)),
							termout.FormatBytes(out.TotalBytes), out.TotalBytes, termout.FormatBytes(int64(out.SpeedBps)),
							active,
							h, m, s,
						)
					} else {
						v.Progress.Progressf(
							"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s | %02d:%02d:%02d",
							termout.FormatBytes(in.TotalBytes), in.TotalBytes, termout.FormatBytes(int64(in.SpeedBps)),
							termout.FormatBytes(out.TotalBytes), out.TotalBytes, termout.FormatBytes(int64(out.SpeedBps)),
							h, m, s,
						)
					}

				}

			case <-done:
				ticker.Stop()
				if v.Ready() {
					// 打印最终进度
					now := time.Now()
					in := statsIn.Stats(now, true)
					out := statsOut.Stats(now, true)
					elapsed := int(now.Sub(statsIn.StartTime()).Seconds())
					h := elapsed / 3600
					m := (elapsed % 3600) / 60
					s := elapsed % 60
					fmt.Fprintf(v.LogWriter,
						"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s | %02d:%02d:%02d\n",
						termout.FormatBytes(in.TotalBytes), in.TotalBytes, termout.FormatBytes(int64(in.SpeedBps)),
						termout.FormatBytes(out.TotalBytes), out.TotalBytes, termout.FormatBytes(int64(out.SpeedBps)),
						h, m, s,
					)
				}
				return
			}
		}
	}()
}

// showProgress 以本会话运行态为状态源渲染进度。
func showProgress(ncconfig *AppNetcatConfig, statsIn, statsOut *termout.ProgressStats, done chan bool, wg *sync.WaitGroup) {
	showProgressView(progressDisplayView{
		Progress:  asProgressFace(ncconfig.LogWriter),
		LogWriter: ncconfig.LogWriter,
		Ready:     func() bool { return ncconfig.runtime.isReady() },
		ConnCount: func() int32 { return ncconfig.runtime.connectionCount() },
	}, statsIn, statsOut, done, wg)
}

// startSessionProgress 按 progressEnabled 启动进度渲染，返回的 stop 须在
// 会话结束时调用——四处手搓 wg/done 舞步（TCP/UDP 监听 keepOpen 两处 +
// 单连接形态）的单一归宿（形态对齐 p2p_orchestration 的 startP2PProgress）。
func startSessionProgress(ncconfig *AppNetcatConfig, statsIn, statsOut *termout.ProgressStats) func() {
	if !ncconfig.progressEnabled {
		return func() {}
	}
	wg := &sync.WaitGroup{}
	done := make(chan bool)
	showProgress(ncconfig, statsIn, statsOut, done, wg)
	return func() {
		done <- true
		wg.Wait()
	}
}

// conflictCheck 逐条裁决旗标互斥（返回 1 即冲突，日志已说明原因）。
func conflictCheck(ncconfig *AppNetcatConfig) int {
	if ncconfig.useMQTTWait && ncconfig.useMQTTHello {
		ncconfig.Logger.Printf("-mqtt-wait and -mqtt-hello cannot be used together\n")
		return 1
	}
	if ncconfig.listenMode && ncconfig.autoP2P != "" {
		ncconfig.Logger.Printf("-l and -p2p cannot be used together\n")
		return 1
	}
	if ncconfig.useIPv4 && ncconfig.useIPv6 {
		ncconfig.Logger.Printf("-4 and -6 cannot be used together\n")
		return 1
	}
	if ncconfig.shadowStream && ncconfig.autoP2P == "" {
		ncconfig.Logger.Printf("-ss and -p2p must be used together\n")
		return 1
	}
	if ncconfig.shadowStream && (ncconfig.plainTransport || isTLSEnabled(ncconfig)) {
		ncconfig.Logger.Printf("-ss and (-plain -tls) cannot be used together\n")
		return 1
	}
	// linkagent 与 link 两形态的互斥由 configureP2PAppMode 的 if/else
	// 分支结构性裁决（linkagent 优先），注册表时代已随 ADR 0009 退役。
	return 0
}

// 用于在数据传输时显示进度
func copyWithProgress(ncconfig *AppNetcatConfig, dst io.Writer, src io.Reader, blocksize int, bufferedReader bool, stats *termout.ProgressStats, readIdleTimeout int) error {
	bufsize := blocksize
	if bufsize < 32*1024 {
		bufsize = 32 * 1024 // reader 缓冲区更大，提高吞吐
	}

	reader := src
	if bufferedReader {
		reader = bufio.NewReaderSize(src, bufsize)
	} // UDP不能用bufio积包，会粘包

	buf := make([]byte, blocksize)
	var n int
	var err, err1 error

	for {
		if ncconfig.ctx != nil {
			select {
			case <-ncconfig.ctx.Done():
				return ncconfig.ctx.Err()
			default:
			}
		}
		rtimeout := false
		if readIdleTimeout > 0 {
			type readDeadliner interface {
				SetReadDeadline(t time.Time) error
			}
			if rd, ok := src.(readDeadliner); ok {
				err = rd.SetReadDeadline(time.Now().Add(time.Duration(readIdleTimeout) * time.Second))
				if err == nil {
					rtimeout = true
				}
			}
		}
		n, err1 = reader.Read(buf)
		if err1 != nil && err1 != io.EOF {
			if rtimeout && os.IsTimeout(err1) {
				ncconfig.Logger.Printf("Read error: %v\n", err1)
			}
			break
		}
		if n == 0 {
			break
		}

		_, err = dst.Write(buf[:n])
		if err != nil {
			//ncconfig.Logger.Printf("Write error: %v\n", err)
			err1 = err
			break
		}

		if stats != nil {
			stats.Update(int64(n))
		}

		if err1 == io.EOF {
			break
		}
	}
	return err1
}

// copyCharDeviceWithProgress 面向字符设备（终端）的行级拷贝：
// 统一换行符（可选 CRLF）并逐行刷新，避免整段缓冲导致的显示迟滞。
func copyCharDeviceWithProgress(ncconfig *AppNetcatConfig, dst io.Writer, src io.Reader, stats *termout.ProgressStats) {
	var n int
	var err, err1 error
	var line string

	reader := bufio.NewReader(src)
	writer := bufio.NewWriter(dst)
	for {
		line, err1 = reader.ReadString('\n')
		if err1 != nil && err1 != io.EOF {
			ncconfig.Logger.Printf("ReadString error: %v\n", err1)
			break
		}

		if len(line) > 0 {
			if line[len(line)-1] == '\n' {
				// 注意：line读到的可能是 "\r\n" 或 "\n"，统一归一为 "\n"
				line = strings.TrimRight(line, "\r\n") // 去掉任何结尾的 \r 或 \n
				line += "\n"
			}
			n, err = writer.WriteString(line)
			if err != nil {
				//ncconfig.Logger.Printf("Write error: %v\n", err)
				break
			}
			writer.Flush()
			if stats != nil {
				stats.Update(int64(n))
			}
		}

		if err1 == io.EOF {
			break
		}
	}
}

// preinitNegotiationConfig 从会话配置快照出协商配置（构造期一次性决策：
// 证书、SNI 与套件意图——意图经 secure.NegotiationIntent.ApplyTo 落地，
// 矩阵唯一来源在 secure 侧）。
func preinitNegotiationConfig(ncconfig *AppNetcatConfig) (*secure.NegotiationConfig, error) {
	config := secure.NewNegotiationConfig()

	// 证书校验保持关闭：旧 -tls-verify 旗标随参数管线退役后无开启路径，
	// 会话安全由会话密钥/PSK 认证承担（自签证书校验无实义）。
	config.InsecureSkipVerify = true

	genCertForced := ncconfig.presharedKey != ""
	certs, err := initTLS(ncconfig, genCertForced)
	if err != nil {
		return nil, err
	}
	config.Certs = certs
	config.TlsSNI = ncconfig.tlsSNI

	keyType := ""
	if ncconfig.presharedKey != "" {
		keyType = "PSK"
	}
	intent := secure.NegotiationIntent{
		IsClient: !ncconfig.listenMode && !ncconfig.tlsServerMode,
		IsUDP:    ncconfig.udpProtocol,
		UseTLS:   isTLSEnabled(ncconfig),
		KCP:      isKCPEnabled(ncconfig),
		KeyType:  keyType,
		Key:      ncconfig.presharedKey,
	}
	if err := intent.ApplyTo(config); err != nil {
		return nil, err
	}

	return config, nil
}

// handleNegotiatedConnection 是协商连接的交付点：协商连接 ↔ 控制台
// （或内置应用替身 IO）双向桥接；内置应用经 spawnBuiltinApp 接管 IO，
// 半关闭与 60 秒收尾超时保证两侧尽量排空。
//
// 上游: handleConnection / runP2PSession
// 下游: spawnBuiltinApp（:mux/:s5s）· copyWithProgress ·
//
//	copyCharDeviceWithProgress · netx.FramedConn（framed stdio）
//
// 不变量: 返回前连接必须 Close；ctx 取消时看门狗协程负责关闭连接
func handleNegotiatedConnection(console net.Conn, ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, stats_in, stats_out *termout.ProgressStats) int {
	defer ncconfig.runtime.exitConnection()
	ncconfig.runtime.enterConnection()

	defer nconn.Close()
	if ncconfig.ctx != nil {
		if done := ncconfig.ctx.Done(); done != nil {
			watchStop := make(chan struct{})
			defer close(watchStop)
			go func() {
				select {
				case <-done:
					_ = nconn.Close()
				case <-watchStop:
				}
			}()
		}
	}

	if !ncconfig.runtime.isReady() {
		stats_in.ResetStart()
		stats_out.ResetStart()
		ncconfig.runtime.markReady()
	}

	// 默认使用标准输入输出
	var input io.ReadCloser = console
	var output io.WriteCloser = console
	var binaryInputMode = false
	var bufsize int = 32 * 1024
	var blocksize int = bufsize

	if !ncconfig.ConsoleMode {
		binaryInputMode = true
	}
	if nconn.IsUDP && !nconn.WithKCP { // KCP内部已经做了分片处理
		//源如果是stdio，应该限制每次拷贝形成的udp包的大小
		if ncconfig.ConsoleMode {
			blocksize = nconn.Config.UdpOutputBlockSize
		}
	}

	if ncconfig.runAppSpawn != nil {
		binaryInputMode = true
		pipeConn, err := spawnBuiltinApp(ncconfig, nconn, stats_in, stats_out)
		if err != nil {
			ncconfig.Logger.Printf("%v\n", err)
			return 1
		}
		input = pipeConn.Host
		output = pipeConn.Host
		defer pipeConn.Close()
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	abort := make(chan struct{})
	connWriter := io.Writer(nconn)
	outputWriter := io.Writer(output)
	inExited := make(chan struct{})  //
	outExited := make(chan struct{}) //
	wg.Add(2)

	// 输入侧经 abort 轮询读包装：远端断开（inExited→close(abort)）后，
	// 本会话残留的 console 读取协程在 ≤200ms 内退出——历史上它阻塞在
	// console.Read 上，keepOpen 切换会话时会吞掉新会话的首段 stdin
	//（第三轮扫描票 03 覆盖时暴露的真竞态）。deadline 不可用的 console
	//（如终端 stdin）退化为旧行为，局限见 errConsoleReadAborted 注释。
	inputReader := io.Reader(input)
	if inputConn, ok := input.(net.Conn); ok {
		inputReader = abortableConsoleReader{conn: inputConn, abort: abort}
	}

	go func() {
		defer wg.Done()
		defer close(outExited)

		if ncconfig.runtime.stdinIsCharDevice() && !binaryInputMode {
			copyCharDeviceWithProgress(ncconfig, nconn, input, stats_out)
		} else {
			copyWithProgress(ncconfig, connWriter, inputReader, blocksize, !nconn.IsUDP, stats_out, 0)
		}

		time.Sleep(1 * time.Second)
		nconn.CloseWrite()
		//ncconfig.Logger.Printf("PID:%d (%s) conn-write routine completed.\n", os.Getpid(), nconn.RemoteAddr().String())
	}()
	// 从连接读取并输出到输出
	go func() {
		defer wg.Done()
		defer close(inExited)

		copyWithProgress(ncconfig, outputWriter, nconn, bufsize, !nconn.IsUDP, stats_in, 0)
		time.Sleep(1 * time.Second)
		//ncconfig.Logger.Printf("PID:%d (%s) conn-read routine completed.\n", os.Getpid(), nconn.RemoteAddr().String())
	}()

	go func() {
		wg.Wait()
		close(done)
	}()

	// 等第一个 goroutine 退出。
	select {
	case <-inExited:
		close(abort)
	case <-outExited:
		//
	}
	select {
	case <-abort:
		//ncconfig.Logger.Printf("PID:%d (%s) Input routine completed.\n", os.Getpid(), nconn.RemoteAddr().String())
	case <-done:
		//ncconfig.Logger.Printf("PID:%d (%s) All routines completed.\n", os.Getpid(), nconn.RemoteAddr().String())
	case <-time.After(60 * time.Second):
		//ncconfig.Logger.Printf("PID:%d (%s) Timeout after one routine exited.\n", os.Getpid(), nconn.RemoteAddr().String())
	}

	//ncconfig.Logger.Printf("PID:%d (%s) closing nconn...\n", os.Getpid(), nconn.RemoteAddr().String())
	nconn.Close()
	//ncconfig.Logger.Printf("PID:%d (%s) connection done.\n", os.Getpid(), nconn.RemoteAddr().String())
	return 0
}

// handleSingleConnection 单连接形态：起进度显示后进入标准处理。
func handleSingleConnection(console net.Conn, ncconfig *AppNetcatConfig, conn net.Conn) int {
	stats_in := termout.NewProgressStats()
	stats_out := termout.NewProgressStats()

	defer startSessionProgress(ncconfig, stats_in, stats_out)()

	return handleConnection(console, ncconfig, ncconfig.connConfig, conn, stats_in, stats_out)
}

// errConsoleReadAborted 是 abort 轮询读在会话中止后的读错误。
// 局限记录：console 不支持 SetReadDeadline（如真实终端 stdin）时，
// abortableConsoleReader 退化为阻塞读——keepOpen 切换仍可能丢首段
// stdin（终端句柄无法抢占在途读，属平台限制）。
var errConsoleReadAborted = errors.New("console read aborted")

// abortableConsoleReader 把 console 的阻塞读转为带 abort 的轮询读：
// 无数据时按 200ms 窗口轮询并复查 abort，关闭后 Read 立即报
// errConsoleReadAborted——残留读取协程因此不吞新会话数据。
type abortableConsoleReader struct {
	conn  net.Conn
	abort chan struct{}
}

// Read 读到数据即刻返回；闲窗以 200ms deadline 轮询复查 abort。
func (r abortableConsoleReader) Read(p []byte) (int, error) {
	for {
		select {
		case <-r.abort:
			return 0, errConsoleReadAborted
		default:
		}
		_ = r.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := r.conn.Read(p)
		if n > 0 {
			return n, nil
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // 轮询窗无数据：复查 abort
			}
			return 0, err
		}
	}
}

// handleConnection 对裸连接执行安全协商，随后进入标准交付。
func handleConnection(console net.Conn, ncconfig *AppNetcatConfig, cfg *secure.NegotiationConfig, conn net.Conn, stats_in, stats_out *termout.ProgressStats) int {
	nconn, err := secure.DoNegotiationContext(ncconfig.ctx, cfg, conn, ncconfig.Logger)
	if err != nil {
		conn.Close()
		fmt.Fprintf(ncconfig.LogWriter, "%sError: %v\n", cfg.Label, err)
		return 1
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

// isKCPEnabled 报告 UDP 承载下是否启用 KCP。
func isKCPEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.udpProtocol && ncconfig.kcpEnabled
}

// parseMultiItems 拆分逗号分隔清单（可随机打乱顺序以均衡负载）。
func parseMultiItems(s string, randomize bool) []string {
	servers := strings.Split(s, ",")
	var result []string
	for _, srv := range servers {
		trimmed := strings.TrimSpace(srv)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	if randomize {
		// 全局 PRNG 自 Go 1.20 起自动播种，rand.Seed 已废弃且属全局突变
		rand.Shuffle(len(result), func(i, j int) { result[i], result[j] = result[j], result[i] })
	}
	return result
}
