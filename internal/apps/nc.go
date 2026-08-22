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
	"sync/atomic"
	"time"

	//_ "net/http/pprof"

	"github.com/mdp/qrterminal/v3"
	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// AppNetcatConfig 是一次会话的完整配置（原跨包可变全局量在去全局化后
// 全部收进此结构，每会话各持一份、并行会话互不渗透）。由结构化构造器
// （NewP2PConfig 等）组装，经 RunParsed 进入执行管线。
type AppNetcatConfig struct {
	ConsoleMode                bool // 以本进程 stdin/stdout 为对端 IO（RunParsed 置位）
	Logger                     *log.Logger
	LogWriter                  io.Writer
	goroutineConnectionCounter int32

	ctx                          context.Context
	callback_OnConnectionDestroy func(localAddrStr, remoteAddrStr string)

	network, host, port, p2pSessionKey string // 目标网络/地址与 P2P 会话密钥
	connConfig                         *secure.NegotiationConfig
	sessionReady                       bool
	tlsVerifyCert                      bool
	keepAlive                          int

	// 链路隧道应用席位（:mux linkagent / :mux link）：构造器结构化选中，
	// 运行期经注册表 Spawn 启动。
	runApp            *BuiltinApp
	runAppConfig      any
	arg_proxyc_Config *ProxyClientConfig
	arg_proxyc_Client *ProxyClient // 预构建的代理客户端（用于链式代理）
	fallbackRelayMode bool

	accessControl *acl.ACL

	proxyProt            string
	proxyAddr            string
	proxyAddr2           string
	auth                 string
	tlsEnabled           bool
	tlsServerMode        bool
	tls10_forced         bool
	tls11_forced         bool
	tls12_forced         bool
	tls13_forced         bool
	tlsECCertEnabled     bool
	tlsRSACertEnabled    bool
	tlsSNI               string
	sslCertFile          string
	sslKeyFile           string
	presharedKey         string
	showQRCode           bool
	autoPSK              bool
	shadowStream         bool
	enableCRLF           bool
	listenMode           bool
	proxyProtocolEnabled bool
	udpProtocol          bool
	useUNIXdomain        bool
	kcpEnabled           bool
	kcpSEnabled          bool
	localbind            string
	localbindIP          string
	progressEnabled      bool
	keepOpen             bool
	useSTUN              bool
	stunSrv              string
	stunServers          []string // 服务器清单解析产物（每会话）
	mqttServers          string
	mqttBrokerServers    []string // 服务器清单解析产物（每会话）
	autoP2P              string
	useMutilPath         bool
	useMQTTWait          bool
	useMQTTHello         bool
	useLAN               bool
	useLANPassive        bool
	p2pWithLanMode       bool
	MQTTHelloPayload     easyp2p.HelloPayload
	useIPv4              bool
	useIPv6              bool
	appMuxLinkAgent      bool
	runAppLink           string
	fileACL              string
	plainTransport       bool
	framedStdio          bool
	framedTCP            bool
	p2pReportURL         string
	featureModulesRun    []string
	verbose              bool
	verboseWithTime      bool
	muxEnabled           bool
	muxLocalPort         string
	muxEngine            string // 多路复用引擎（每会话；默认 smux）
	muxKeepAliveTimeout  int    // mux keepalive 秒数（每会话）
	muxLastListenAddress string // -l 0 随机端口的记忆（每会话重绑复用）
	muxLocalListener     net.Listener
	muxBinaryIO          bool // 构造期预置：被动并发 mux 会话不保留控制台 IO
	dialreadTimeout      int
	outputLogFile        string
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

// RunParsed 以解析好的配置运行主执行管线，是 cobra 子命令的执行路径。
// 入口直收 net.Conn——stdio 适配由调用方（cli 构造点）内联提供。
func RunParsed(console net.Conn, config *AppNetcatConfig) int {
	config.ConsoleMode = true
	ensureSignalHandler()
	return App_Netcat_main_withconfig(console, config)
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

// App_Netcat_main_withconfig 是主执行管线：功能模块（nat-check）→
// 本地 mux 监听预启 → 按 P2P/监听/拨号三形态分派。
func App_Netcat_main_withconfig(console net.Conn, config *AppNetcatConfig) int {
	startPprofFromEnv(config)
	defer console.Close()
	if len(config.featureModulesRun) != 0 {
		return runFeatureModules(console, config)
	}

	if isLocalMuxMode(config) && config.muxLocalListener == nil && config.muxLocalPort != "-" {
		ln, err := prepareLocalListener(config.muxLocalPort, &config.muxLastListenAddress)
		if err != nil {
			config.Logger.Printf("Error starting local mux listener on %s: %v\n", config.muxLocalPort, err)
			return 1
		}
		config.muxLocalListener = ln
		config.Logger.Printf("Mux local listener started on %s\n", ln.Addr().String())
	}

	if config.p2pSessionKey != "" {
		// P2P 编排（模式选择、竞速、上报、会合、中继、密码套件）整体
		// 收敛在 p2p_orchestration.go；此处只做模式分派。
		return RunP2PSession(console, newP2PSessionOptions(config))
	} else {
		if config.listenMode {
			return runListenMode(console, config, config.network, config.host, config.port)
		}
		return runDialMode(console, config, config.network, config.host, config.port)
	}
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

// p2pSettings 把每会话的服务器列表打包为 P2P 库的会话设置；
// 其余旋钮继承库默认值，避免部分构造把默认值零化。
func (ncconfig *AppNetcatConfig) p2pSettings() *easyp2p.SessionSettings {
	settings := easyp2p.DefaultSessionSettings()
	settings.MQTTBrokerServers = ncconfig.mqttBrokerServers
	settings.STUNServers = ncconfig.stunServers
	return settings
}

// isEnabledMuxMode 报告是否处于任一 mux 形态。
func isEnabledMuxMode(ncconfig *AppNetcatConfig) bool {
	return ncconfig.muxEnabled || ncconfig.muxLocalPort != ""
}

// isLocalMuxMode 报告是否为带本地监听口的 mux 形态（客户端侧）。
func isLocalMuxMode(ncconfig *AppNetcatConfig) bool {
	return isEnabledMuxMode(ncconfig) && ncconfig.muxLocalPort != ""
}

// isAppModeRequiredKeepOpen 报告该应用形态是否隐含常驻（keep-open）。
func isAppModeRequiredKeepOpen(ncconfig *AppNetcatConfig) bool {
	return ncconfig.appMuxLinkAgent || ncconfig.runAppLink != "" || ncconfig.muxLocalPort != ""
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
			portInt, err := easyp2p.GetFreePort()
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

	if ncconfig.useSTUN {
		if err = ShowPublicIP(ncconfig, network, addr.String()); err != nil {
			ncconfig.Logger.Printf("Error getting public IP: %v\n", err)
			return 1
		}
		time.Sleep(1500 * time.Millisecond)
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

	logDiscard := termout.NewLog(io.Discard, "[UDPSession] ", log.LstdFlags|log.Lmsgprefix)
	usessListener, err := netx.NewUDPSessionListener(uconn, 65535, logDiscard)
	if err != nil {
		ncconfig.Logger.Printf("Error NewUDPSessionListener: %v\n", err)
		return 1
	}
	defer usessListener.Close()

	if ncconfig.keepOpen {
		stats_in := termout.NewProgressStats()
		stats_out := termout.NewProgressStats()
		if ncconfig.progressEnabled {
			wg := &sync.WaitGroup{}
			done := make(chan bool)
			showProgress(ncconfig, stats_in, stats_out, done, wg)
		}
		for {
			newSess, err := usessListener.Accept()
			if err != nil {
				if err == net.ErrClosed {
					ncconfig.Logger.Printf("UDPSessionListener accept failed: %v\n", err)
					return 1
				}
				continue
			}
			if !acl.ACL_inbound_allow(ncconfig.accessControl, newSess.RemoteAddr()) {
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
		if !acl.ACL_inbound_allow(ncconfig.accessControl, newSess.RemoteAddr()) {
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
	if ncconfig.useUNIXdomain {
		listenAddr = port
		if err := cleanupUnixSocket(port); err != nil {
			ncconfig.Logger.Printf("%v\n", err)
			return 1
		}
	}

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
		if ncconfig.useSTUN {
			if err = ShowPublicIP(ncconfig, network, listenAddr); err != nil {
				ncconfig.Logger.Printf("Error getting public IP: %v\n", err)
				return 1
			}
			lc.Control = netx.ControlTCP
		}
		listener, err = lc.Listen(context.Background(), network, listenAddr)
		if err != nil {
			ncconfig.Logger.Printf("Error listening on %s: %v\n", listenAddr, err)
			return 1
		}
		defer listener.Close()
	}

	if ncconfig.proxyProtocolEnabled {
		if listener.Addr().Network() == "unix" {
			ncconfig.Logger.Printf("Warning: -pp is ignored on unix-domain sockets\n")
		} else {
			listener = NewPPListener(listener)
			ncconfig.Logger.Printf("PROXY protocol v1/v2 acceptance enabled (strict)\n")
		}
	}

	ncconfig.Logger.Printf("Listening %s on %s\n", listener.Addr().Network(), listener.Addr().String())
	if port == "0" {
		//记下成功绑定的端口，keepOpen的话，如果需要重新监听就继续用这个端口
		listenAddr = listener.Addr().String()
	}

	if ncconfig.keepOpen {
		stats_in := termout.NewProgressStats()
		stats_out := termout.NewProgressStats()
		if ncconfig.progressEnabled {
			wg := &sync.WaitGroup{}
			done := make(chan bool)
			showProgress(ncconfig, stats_in, stats_out, done, wg)
		}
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
			if conn.LocalAddr().Network() == "unix" {
				go func(c net.Conn) {
					addr := c.LocalAddr().String()
					ncconfig.Logger.Printf("Connection on %s received!\n", addr)
					handleConnection(console, ncconfig, ncconfig.connConfig, c, stats_in, stats_out)
					ncconfig.Logger.Printf("Connection on %s closed!\n", addr)
				}(conn)
			} else {
				if !acl.ACL_inbound_allow(ncconfig.accessControl, conn.RemoteAddr()) {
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
			}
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

		if conn.LocalAddr().Network() == "unix" {
			ncconfig.Logger.Printf("Connection on %s received!\n", conn.LocalAddr().String())
		} else {
			if !acl.ACL_inbound_allow(ncconfig.accessControl, conn.RemoteAddr()) {
				ncconfig.Logger.Printf("ACL refused: %s\n", conn.RemoteAddr())
				conn.Close()
				return 1
			}
			ncconfig.Logger.Printf("Connected from: %s\n", conn.RemoteAddr().String())
		}
		return handleSingleConnection(console, ncconfig, conn)
	}
}

// runDialMode 在主动连接模式下启动客户端
func runDialMode(console net.Conn, ncconfig *AppNetcatConfig, network, host, port string) int {
	var conn net.Conn
	var err error

	proxyClient, err := getProxyClient(ncconfig)
	if err != nil {
		ncconfig.Logger.Printf("Error create proxy client: %v\n", err)
		return 1
	}

	if ncconfig.useUNIXdomain {
		conn, err = net.Dial("unix", port)
	} else {
		var localAddr net.Addr
		if ncconfig.localbind != "" {
			switch {
			case strings.HasPrefix(network, "tcp"):
				localAddr, err = net.ResolveTCPAddr(network, ncconfig.localbind)
			case strings.HasPrefix(network, "udp"):
				localAddr, err = net.ResolveUDPAddr(network, ncconfig.localbind)
			}
			if err != nil {
				ncconfig.Logger.Printf("Error resolving address: %v\n", err)
				return 1
			}
		}

		if ncconfig.useSTUN {
			if ncconfig.localbind == "" {
				ncconfig.Logger.Printf("-stun need be with -local while connecting\n")
				return 1
			}
			if err = ShowPublicIP(ncconfig, network, localAddr.String()); err != nil {
				ncconfig.Logger.Printf("Error getting public IP: %v\n", err)
				return 1
			}
		}

		if localAddr == nil {
			dialTimeout := 20 * time.Second
			if ncconfig.dialreadTimeout != 0 {
				dialTimeout = time.Duration(ncconfig.dialreadTimeout) * time.Second
			}
			conn, err = proxyClient.DialTimeout(network, net.JoinHostPort(host, port), dialTimeout)
		} else {
			dialer := &net.Dialer{LocalAddr: localAddr}
			switch {
			case strings.HasPrefix(network, "tcp"):
				dialer.Control = netx.ControlTCP
			case strings.HasPrefix(network, "udp"):
				dialer.Control = netx.ControlUDP
			}
			if ncconfig.dialreadTimeout != 0 {
				dialer.Timeout = time.Duration(ncconfig.dialreadTimeout) * time.Second
			}
			conn, err = dialer.Dial(network, net.JoinHostPort(host, port))
		}
	}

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
			if pktConn, ok := conn.(*netx.ConnFromPacketConn); ok {
				if s5conn, ok := pktConn.PacketConn.(*Socks5UDPPacketConn); ok {
					proxyRemoteAddr = s5conn.GetUDPAssociateAddr().String()
				}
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

// runFeatureModules 运行非连接型功能模块（当前仅 nat-checker）。
func runFeatureModules(console net.Conn, ncconfig *AppNetcatConfig) int {
	ret := 0
	for _, module := range ncconfig.featureModulesRun {
		switch module {
		case "nat-checker":
			ret = runNATChecker(console, ncconfig)
			if ret != 0 {
				return ret
			}
		default:
			ncconfig.Logger.Printf("Unknown feature module: %s\n", module)
			return 1
		}
	}
	return 0
}

// runNATChecker 执行 NAT 检测：全部出口 STUN 探测并汇总公网映射与
// NAT 类型。
func runNATChecker(console net.Conn, ncconfig *AppNetcatConfig) int {
	network := "any"
	if ncconfig.udpProtocol {
		network = "udp"
	}
	if ncconfig.useIPv4 {
		network += "4"
	} else if ncconfig.useIPv6 {
		network += "6"
	}
	networksToTryStun, err := easyp2p.NetworksForStun(network)
	if err != nil {
		ncconfig.Logger.Printf("failed: %v\n", err)
		return 1
	}

	ncconfig.Logger.Printf("STUN Results (Local -> NAT -> STUNServer)\n")
	ncconfig.Logger.Printf("-----------\n")

	stunServers := ncconfig.stunServers

	stunStart := time.Now()
	Addresses, allSTUNResults, err := easyp2p.DetectNATAddressInfoContext(ncconfig.ctx, networksToTryStun, ncconfig.localbind, nil, io.Discard)
	stunElapsed := time.Since(stunStart).Truncate(time.Millisecond)
	if len(allSTUNResults) > 0 && len(Addresses) > 0 {
		for _, r := range allSTUNResults {
			srv := strings.TrimPrefix(stunServers[r.Index], "udp://")
			srv = strings.TrimPrefix(srv, "tcp://")
			if r.Err != nil {
				ncconfig.Logger.Printf("%s://%s\t(failed, elapsed %s)\n", r.Network, srv, r.Elapsed)
			}
		}

		succeeded := 0
		for _, r := range allSTUNResults {
			srv := strings.TrimPrefix(stunServers[r.Index], "udp://")
			srv = strings.TrimPrefix(srv, "tcp://")
			if r.Err == nil {
				succeeded += 1
				ncconfig.Logger.Printf("%s://%s\t(elapsed %s)\n", r.Network, srv, r.Elapsed)
				ncconfig.Logger.Printf("    %s -> %s -> %s\n", r.Local, r.Nat, r.Remote)
			}
		}

		ncconfig.Logger.Printf("\n")
		ncconfig.Logger.Printf("NAT Summary (%d STUN servers, %d answers, elapsed %s)\n", len(stunServers), succeeded, stunElapsed)
		ncconfig.Logger.Printf("-----------\n")

		for _, info := range Addresses {
			net := info.Network
			nattype := info.NatType
			lan := info.Lan
			nat := info.Nat
			if lan == nat {
				ncconfig.Logger.Printf("%-5s: %s (%s)\n", net, nat, nattype)
			} else {
				ncconfig.Logger.Printf("%-5s: LAN=%s | NAT=%s (%s)\n", net, lan, nat, nattype)
			}
		}

		return 0
	} else {
		if err != nil {
			ncconfig.Logger.Printf("failed after %s: %v\n", stunElapsed, err)
		} else {
			ncconfig.Logger.Printf("failed after %s\n", stunElapsed)
		}
	}

	return 1
}

// init_TLS 准备 TLS 证书：显式证书文件优先，否则按 EC（可 PSK 派生）/
// RSA 开关生成；服务端形态强制持有证书。
func init_TLS(ncconfig *AppNetcatConfig, genCertForced bool) ([]tls.Certificate, error) {
	var certs []tls.Certificate
	if isTLSEnabled(ncconfig) {
		if ncconfig.listenMode || ncconfig.kcpSEnabled {
			ncconfig.tlsServerMode = true
		}
		if genCertForced || ncconfig.tlsServerMode {
			if ncconfig.sslCertFile != "" && ncconfig.sslKeyFile != "" {
				ncconfig.Logger.Printf("Loading cert...")
				cert, err := secure.LoadCertificate(ncconfig.sslCertFile, ncconfig.sslKeyFile)
				if err != nil {
					return nil, fmt.Errorf("error load certificate: %w", err)
				}
				certs = append(certs, *cert)
				ncconfig.tlsECCertEnabled = false
				ncconfig.tlsRSACertEnabled = false
			} else {
				if !ncconfig.tlsECCertEnabled && !ncconfig.tlsRSACertEnabled {
					return nil, fmt.Errorf("EC and RSA both are disabled")
				}
				if ncconfig.tlsECCertEnabled {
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
				}
				if ncconfig.tlsRSACertEnabled {
					ncconfig.Logger.Printf("Generating RSA cert...")
					cert, err := secure.GenerateRSACertificate(ncconfig.tlsSNI)
					if err != nil {
						return nil, fmt.Errorf("error generating RSA certificate: %w", err)
					}
					certs = append(certs, *cert)
				}
			}

			ncconfig.Logger.Printf("Certificate initialization completed.")
		}
	}
	return certs, nil
}

// isTLSEnabled 报告任一 TLS 开关是否启用。
func isTLSEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.tlsServerMode || ncconfig.tlsEnabled || ncconfig.tls10_forced || ncconfig.tls11_forced || ncconfig.tls12_forced || ncconfig.tls13_forced
}

// disableTLS 熄灭全部 TLS 开关。
func disableTLS(ncconfig *AppNetcatConfig) {
	ncconfig.tlsEnabled = false
	ncconfig.tlsServerMode = false
	ncconfig.tls10_forced = false
	ncconfig.tls11_forced = false
	ncconfig.tls12_forced = false
	ncconfig.tls13_forced = false
}

// progressDisplayView 进度显示的宿主视图：输出目标、会话就绪与连接计数。
// 主调度（监听/直连）与 P2P 编排模块共用同一渲染器，状态源各自适配。
type progressDisplayView struct {
	LogWriter io.Writer
	Ready     func() bool
	ConnCount func() int32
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
				if v.Ready() {
					now := time.Now()
					in := statsIn.Stats(now, false)
					out := statsOut.Stats(now, false)
					elapsed := int(now.Sub(statsIn.StartTime()).Seconds())
					h := elapsed / 3600
					m := (elapsed % 3600) / 60
					s := elapsed % 60
					connCount := v.ConnCount()
					if connCount > 1 {
						fmt.Fprintf(v.LogWriter,
							"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s | %d | %02d:%02d:%02d\r",
							termout.FormatBytes(in.TotalBytes), in.TotalBytes, termout.FormatBytes(int64(in.SpeedBps)),
							termout.FormatBytes(out.TotalBytes), out.TotalBytes, termout.FormatBytes(int64(out.SpeedBps)),
							connCount,
							h, m, s,
						)
					} else if connCount == 1 {
						fmt.Fprintf(v.LogWriter,
							"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s | %02d:%02d:%02d\r",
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

// showProgress 以本会话配置为状态源渲染进度。
func showProgress(ncconfig *AppNetcatConfig, statsIn, statsOut *termout.ProgressStats, done chan bool, wg *sync.WaitGroup) {
	showProgressView(progressDisplayView{
		LogWriter: ncconfig.LogWriter,
		Ready:     func() bool { return ncconfig.sessionReady },
		ConnCount: func() int32 { return atomicLoadConnectionCount(ncconfig) },
	}, statsIn, statsOut, done, wg)
}

// atomicLoadConnectionCount 原子读当前在途连接计数。
func atomicLoadConnectionCount(ncconfig *AppNetcatConfig) int32 {
	return atomic.LoadInt32(&ncconfig.goroutineConnectionCounter)
}

// conflictCheck 逐条裁决旗标互斥（返回 1 即冲突，日志已说明原因）。
func conflictCheck(ncconfig *AppNetcatConfig) int {
	if ncconfig.useMQTTWait && ncconfig.useMQTTHello {
		ncconfig.Logger.Printf("-mqtt-wait and -mqtt-hello cannot be used together\n")
		return 1
	}
	if ncconfig.proxyAddr != "" && ncconfig.useSTUN {
		ncconfig.Logger.Printf("-stun and -x cannot be used together\n")
		return 1
	}
	if ncconfig.proxyProt == "connect" && (ncconfig.udpProtocol || ncconfig.kcpEnabled || ncconfig.kcpSEnabled) {
		ncconfig.Logger.Printf("http proxy and udp cannot be used together\n")
		return 1
	}
	if ncconfig.listenMode && ncconfig.autoP2P != "" {
		ncconfig.Logger.Printf("-l and -p2p cannot be used together\n")
		return 1
	}
	if ncconfig.presharedKey != "" && (ncconfig.tlsRSACertEnabled || (ncconfig.sslCertFile != "" && ncconfig.sslKeyFile != "") || ncconfig.autoPSK) {
		ncconfig.Logger.Printf("-psk and (-tlsrsa -ssl-cert -ssl-key -auto-psk) cannot be used together\n")
		return 1
	}
	if ncconfig.useIPv4 && ncconfig.useIPv6 {
		ncconfig.Logger.Printf("-4 and -6 cannot be used together\n")
		return 1
	}
	if ncconfig.p2pWithLanMode && ncconfig.autoP2P == "" {
		ncconfig.Logger.Printf("-p2p-with-lan must be used with -p2p\n")
		return 1
	}
	if ncconfig.p2pWithLanMode && (ncconfig.useLAN || ncconfig.useLANPassive) {
		ncconfig.Logger.Printf("-p2p-with-lan cannot be used with -lan or -lan-passive\n")
		return 1
	}
	if ncconfig.p2pWithLanMode && ncconfig.useMQTTWait && !ncconfig.keepOpen {
		ncconfig.Logger.Printf("passive -p2p-with-lan mode requires -keep-open\n")
		return 1
	}
	if ncconfig.useUNIXdomain && (ncconfig.useIPv6 || ncconfig.useIPv4 || ncconfig.useSTUN || ncconfig.udpProtocol || ncconfig.kcpEnabled || ncconfig.kcpSEnabled || ncconfig.localbind != "" || ncconfig.proxyAddr != "") {
		ncconfig.Logger.Printf("-U and (-4 -6 -stun -u -kcp -kcps -bind -x) cannot be used together\n")
		return 1
	}
	if (ncconfig.sslCertFile != "" && ncconfig.sslKeyFile == "") || (ncconfig.sslCertFile == "" && ncconfig.sslKeyFile != "") {
		ncconfig.Logger.Printf("-ssl-cert and -ssl-key both must be set, only one given")
		return 1
	}
	if (ncconfig.sslCertFile != "" && ncconfig.sslKeyFile != "") && !isTLSEnabled(ncconfig) {
		ncconfig.Logger.Printf("-ssl-cert and -ssl-key set without -tls ?\n")
		return 1
	}
	if (ncconfig.sslCertFile != "" && ncconfig.sslKeyFile != "") && (ncconfig.autoP2P != "") {
		ncconfig.Logger.Printf("(-ssl-cert -ssl-key) and (-p2p -p2p-tcp) cannot be used together\n")
		return 1
	}
	if ncconfig.autoPSK && ncconfig.autoP2P == "" {
		ncconfig.Logger.Printf("-auto-psk and -p2p must be used together\n")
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
	// mux 模式与 :mux 的互斥由注册表中 :mux 席位的 Configure 统一裁决。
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
				// 注意：line读到的可能是 "\r\n" 或 "\n"，都要统一处理
				line = strings.TrimRight(line, "\r\n") // 去掉任何结尾的 \r 或 \n
				if ncconfig.enableCRLF {
					line += "\r\n" // 统一加上 CRLF
				} else {
					line += "\n"
				}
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
// 证书、角色、安全层映射 tls/dtls/ss/dss 与 KCP）。
func preinitNegotiationConfig(ncconfig *AppNetcatConfig) (*secure.NegotiationConfig, error) {
	config := secure.NewNegotiationConfig()

	config.InsecureSkipVerify = !ncconfig.tlsVerifyCert
	config.KeepAlive = ncconfig.keepAlive

	genCertForced := ncconfig.presharedKey != ""
	certs, err := init_TLS(ncconfig, genCertForced)
	if err != nil {
		return nil, err
	}
	config.Certs = certs
	config.TlsSNI = ncconfig.tlsSNI
	config.ReadIdleTimeoutSecond = ncconfig.dialreadTimeout
	if ncconfig.dialreadTimeout != 0 {
		if config.UDPIdleTimeoutSecond == secure.DefaultUDPIdleTimeoutSecond {
			config.UDPIdleTimeoutSecond = ncconfig.dialreadTimeout
		}
	}

	if ncconfig.listenMode || ncconfig.kcpSEnabled || ncconfig.tlsServerMode {
		config.IsClient = false
	} else {
		config.IsClient = true
	}

	if ncconfig.presharedKey != "" {
		config.KeyType = "PSK"
		config.Key = ncconfig.presharedKey
	} else if ncconfig.autoPSK {
		config.KeyType = "ECDHE"
	}

	if ncconfig.udpProtocol {
		config.KcpWithUDP = isKCPEnabled(ncconfig)
		if isTLSEnabled(ncconfig) {
			config.SecureLayer = "dtls"
		} else if config.KcpWithUDP && (config.Key != "" || ncconfig.autoPSK) {
			config.KcpEncryption = true
		} else if config.Key != "" || ncconfig.autoPSK {
			config.SecureLayer = "dss"
		}
	} else {
		if isTLSEnabled(ncconfig) {
			if ncconfig.tls10_forced {
				config.SecureLayer = "tls10"
			} else if ncconfig.tls11_forced {
				config.SecureLayer = "tls11"
			} else if ncconfig.tls12_forced {
				config.SecureLayer = "tls12"
			} else if ncconfig.tls13_forced {
				config.SecureLayer = "tls13"
			} else {
				config.SecureLayer = "tls"
			}
		} else if config.Key != "" || ncconfig.autoPSK {
			config.SecureLayer = "ss"
		}

		config.FramedTCP = ncconfig.framedTCP
	}

	return config, nil
}

// handleMuxChannelConnection 把一条 mux 流当作裸连接进入标准处理
// （流本身已加密，无需再协商）。
func handleMuxChannelConnection(console net.Conn, ncconfig *AppNetcatConfig, channel net.Conn, stats_in, stats_out *termout.ProgressStats) int {
	nconn := &secure.NegotiatedConn{
		Config:     secure.NewNegotiationConfig(),
		ConnLayers: []net.Conn{channel},
		TopLayer:   channel,
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

// handleNegotiatedConnection 是协商连接的交付点：协商连接 ↔ 控制台
// （或内置应用替身 IO）双向桥接；内置应用经 spawnBuiltinApp 接管 IO，
// 半关闭与 60 秒收尾超时保证两侧尽量排空。
//
// 上游: handleConnection / handleP2PConnection / handleMuxChannelConnection
// 下游: spawnBuiltinApp（:mux/:s5s）· copyWithProgress ·
//
//	copyCharDeviceWithProgress · netx.FramedConn（framed stdio）
//
// 不变量: 返回前连接必须 Close；ctx 取消时看门狗协程负责关闭连接
func handleNegotiatedConnection(console net.Conn, ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, stats_in, stats_out *termout.ProgressStats) int {
	defer atomic.AddInt32(&ncconfig.goroutineConnectionCounter, -1)
	atomic.AddInt32(&ncconfig.goroutineConnectionCounter, 1)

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

	localAddrStr := nconn.LocalAddr().String()
	remoteAddrStr := nconn.RemoteAddr().String()
	defer func() {
		if ncconfig.callback_OnConnectionDestroy != nil {
			ncconfig.callback_OnConnectionDestroy(localAddrStr, remoteAddrStr)
		}
	}()

	if !ncconfig.sessionReady {
		stats_in.ResetStart()
		stats_out.ResetStart()
		ncconfig.sessionReady = true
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

	if ncconfig.runApp != nil {
		binaryInputMode = true
		pipeConn, err := spawnBuiltinApp(ncconfig, nconn, stats_in, stats_out)
		if err != nil {
			ncconfig.Logger.Printf("%v\n", err)
			return 1
		}
		input = pipeConn.In
		output = pipeConn.Out
		defer pipeConn.Close()
	}

	if ncconfig.framedStdio {
		fc := netx.NewFramedConn(input, output)
		input = fc
		output = fc
		//framed了，表示进来的数据流本身是有边界的，拷贝时就blocksize就按缓冲区最大能力拷贝
		blocksize = bufsize
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	abort := make(chan struct{})
	connWriter := io.Writer(nconn)
	outputWriter := io.Writer(output)
	inExited := make(chan struct{})  //
	outExited := make(chan struct{}) //
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer close(outExited)

		info, err := os.Stdin.Stat()
		if err == nil && info.Mode()&os.ModeCharDevice != 0 && !binaryInputMode {
			copyCharDeviceWithProgress(ncconfig, nconn, input, stats_out)
		} else {
			copyWithProgress(ncconfig, connWriter, input, blocksize, !nconn.IsUDP, stats_out, 0)
		}

		time.Sleep(1 * time.Second)
		nconn.CloseWrite()
		//ncconfig.Logger.Printf("PID:%d (%s) conn-write routine completed.\n", os.Getpid(), nconn.RemoteAddr().String())
	}()
	// 从连接读取并输出到输出
	go func() {
		defer wg.Done()
		defer close(inExited)

		copyWithProgress(ncconfig, outputWriter, nconn, bufsize, !nconn.IsUDP, stats_in, ncconfig.dialreadTimeout)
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

	if ncconfig.progressEnabled {
		wg := &sync.WaitGroup{}
		done := make(chan bool)
		showProgress(ncconfig, stats_in, stats_out, done, wg)
		defer func() {
			done <- true
			wg.Wait()
		}()
	}

	return handleConnection(console, ncconfig, ncconfig.connConfig, conn, stats_in, stats_out)
}

// handleConnection 对裸连接执行安全协商，随后按 mux/普通形态分发。
func handleConnection(console net.Conn, ncconfig *AppNetcatConfig, cfg *secure.NegotiationConfig, conn net.Conn, stats_in, stats_out *termout.ProgressStats) int {
	nconn, err := secure.DoNegotiationContext(ncconfig.ctx, cfg, conn, ncconfig.Logger)
	if err != nil {
		conn.Close()
		fmt.Fprintf(ncconfig.LogWriter, "%sError: %v\n", cfg.Label, err)
		return 1
	}

	if isEnabledMuxMode(ncconfig) {
		return handleMuxConnection(console, ncconfig, nconn, stats_in, stats_out)
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

// handleP2PConnection 是 P2P 编排的连接交付点：按本端 mux 配置或对端
// hello 载荷里的 mux 能力位决定 mux/普通分发。
func handleP2PConnection(console net.Conn, ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, stats_in *termout.ProgressStats, stats_out *termout.ProgressStats) int {
	ctrlPayload := easyp2p.HelloPayloadFromString(nconn.MQTTHelloCtrlPayload)

	muxVal, _ := ctrlPayload.GetControlValue("mux")

	if isEnabledMuxMode(ncconfig) || muxVal == "1" {
		return handleMuxConnection(console, ncconfig, nconn, stats_in, stats_out)
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

// NetcatMuxStreamHandler 是本地监听连接与 mux 流的配对处理函数。
type NetcatMuxStreamHandler func(client, server net.Conn)

// runMuxLocalListener 本地 mux 客户端的监听循环：每个本地连接打开一条
// mux 流并交给 handler（会话关闭连带关闭监听）。
func runMuxLocalListener(ncconfig *AppNetcatConfig, session interface{}, doneChan <-chan struct{}, handler NetcatMuxStreamHandler) error {
	defer ncconfig.muxLocalListener.Close()

	// 监听 doneChan (Session 死则 Listener 死)
	go func() {
		<-doneChan
		ncconfig.muxLocalListener.Close()
	}()

	handleConn := func(c net.Conn) {
		defer c.Close()
		stream, err := openMuxStream(session)
		if err != nil {
			ncconfig.Logger.Println("mux Open failed:", err)
			return
		}
		streamWithCloseWrite := newStreamWrapper(stream, muxSessionRemoteAddr(session), muxSessionLocalAddr(session))
		defer streamWithCloseWrite.Close()
		handler(c, streamWithCloseWrite)
	}

	for {
		conn, err := ncconfig.muxLocalListener.Accept()
		if err != nil {
			select {
			case <-doneChan:
				return fmt.Errorf("mux session closed")
			default:
				return fmt.Errorf("listener accept failed: %v", err)
			}
		}

		go handleConn(conn)
	}
}

// handleMuxConnection 处理 mux 形态连接：本地监听口形态为客户端侧
// （"-" 口则直接开一条流），否则为服务端侧接受流并逐条服务。
func handleMuxConnection(console net.Conn, ncconfig *AppNetcatConfig, conn net.Conn, stats_in, stats_out *termout.ProgressStats) int {
	defer conn.Close()
	isClient := false
	if isLocalMuxMode(ncconfig) {
		isClient = true
		if ncconfig.muxLocalListener == nil && ncconfig.muxLocalPort != "-" {
			ln, err := prepareLocalListener(ncconfig.muxLocalPort, &ncconfig.muxLastListenAddress)
			if err != nil {
				ncconfig.Logger.Printf("Error starting local mux listener on %s: %v\n", ncconfig.muxLocalPort, err)
				return 1
			}
			ncconfig.muxLocalListener = ln
		}
	}

	session, err := createMuxSession(ncconfig.muxEngine, ncconfig.muxKeepAliveTimeout, conn, isClient)
	if err != nil {
		ncconfig.Logger.Printf("create mux session failed: %v", err)
		return 1
	}

	ncconfig.ConsoleMode = false
	listener := newMuxListener(session)
	defer listener.Close()

	if isClient {
		if ncconfig.muxLocalPort == "-" {
			stream, err := openMuxStream(session)
			if err != nil {
				ncconfig.Logger.Println("mux Open failed:", err)
				return 1
			}
			server := newStreamWrapper(stream, muxSessionRemoteAddr(session), muxSessionLocalAddr(session))
			handleMuxChannelConnection(console, ncconfig, server, stats_in, stats_out)
		} else {
			ncconfig.Logger.Printf(
				"Mux client ready, remote service mapped to %s",
				ncconfig.muxLocalListener.Addr(),
			)

			sessionDone := make(chan struct{})
			go func() {
				defer close(sessionDone)
				stream, err := listener.Accept()
				if err != nil {
					return
				}
				stream.Close()
			}()

			handler := func(client, server net.Conn) {
				cliRaddr := client.RemoteAddr().String()
				ncconfig.Logger.Printf(
					"Open mux stream from %s",
					cliRaddr,
				)
				handleMuxChannelConnection(client, ncconfig, server, stats_in, stats_out)
				ncconfig.Logger.Printf(
					"Close mux stream from %s",
					cliRaddr,
				)
			}
			err = runMuxLocalListener(ncconfig, session, sessionDone, handler)
			ncconfig.muxLocalListener = nil //runMuxLocalListener总是会Close它，这里重置nil
			if err != nil {
				return 1
			}
		}
	} else {
		ncconfig.Logger.Printf("Enter mux server mode\n")
		for {
			stream, err := listener.Accept()
			if err != nil {
				if err == io.EOF {
					return 0
				}
				return 1
			}

			go handleMuxChannelConnection(console, ncconfig, stream, stats_in, stats_out)
		}
	}

	return 0
}

// isKCPEnabled 报告 UDP 承载下是否启用 KCP（kcp/kcps 任一）。
func isKCPEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.udpProtocol && (ncconfig.kcpEnabled || ncconfig.kcpSEnabled)
}

// firstSuccessfulSTUNResult 取首个成功的 STUN 结果（全部失败时合并错误）。
func firstSuccessfulSTUNResult(results []*easyp2p.STUNResult, stunServers []string) (*easyp2p.STUNResult, error) {
	var failures []error
	for _, result := range results {
		if result == nil {
			continue
		}
		if result.Err != nil {
			failures = append(failures, result.Err)
			continue
		}
		if result.Nat == "" {
			failures = append(failures, fmt.Errorf("STUN server %d returned an empty public address", result.Index))
			continue
		}
		if result.Index < 0 || result.Index >= len(stunServers) {
			return nil, fmt.Errorf("STUN result server index %d is out of range", result.Index)
		}
		return result, nil
	}
	if len(failures) > 0 {
		return nil, fmt.Errorf("all STUN servers failed: %w", errors.Join(failures...))
	}
	return nil, fmt.Errorf("no STUN results returned")
}

// ShowPublicIP 以 STUN 探测并打印本出口的公网地址（-stun 附属显示）。
func ShowPublicIP(ncconfig *AppNetcatConfig, network, bind string) error {
	results, err := easyp2p.GetPublicIPsContext(ncconfig.ctx, network, bind, 3500*time.Millisecond, false, nil)
	if err != nil {
		return err
	}
	result, err := firstSuccessfulSTUNResult(results, ncconfig.stunServers)
	if err != nil {
		return err
	}

	ncconfig.Logger.Printf("Public Address: %s (via %s)\n", result.Nat, ncconfig.stunServers[result.Index])
	return nil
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
		rand.Seed(time.Now().UnixNano())
		rand.Shuffle(len(result), func(i, j int) { result[i], result[j] = result[j], result[i] })
	}
	return result
}

// cleanupUnixSocket 检查指定路径的文件是否是Unix域套接字，如果是则删除它。
func cleanupUnixSocket(path string) error {
	fileInfo, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		// 其他错误，例如权限问题
		return fmt.Errorf("could not stat %s: %w", path, err)
	}

	// 检查文件类型是否为 Unix 域套接字
	if fileInfo.Mode().Type() == os.ModeSocket {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("failed to remove existing Unix socket %s: %w", path, err)
		}
	} else {
		// 目标路径存在但不是 Unix 域套接字，应避免删除
		return fmt.Errorf("path %s exists but is not a Unix socket (mode: %s), refusing to remove it", path, fileInfo.Mode().String())
	}
	return nil
}
