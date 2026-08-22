package apps

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	//_ "net/http/pprof"

	"github.com/mdp/qrterminal/v3"
	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/misc"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
)

type AppNetcatConfig struct {
	ConsoleMode                bool
	Logger                     *log.Logger
	LogWriter                  io.Writer
	goroutineConnectionCounter int32

	ctx                          context.Context
	callback_OnConnectionDestroy func(localAddrStr, remoteAddrStr string)

	network, host, port, p2pSessionKey string
	connConfig                         *secure.NegotiationConfig
	sessionReady                       bool
	tlsVerifyCert                      bool
	keepAlive                          int

	// -e 的用户输入在 configureAppMode 解析一次后，经注册表落地为
	// runApp/runAppArgs/runAppConfig，运行期不再回读字符串。
	runApp            *BuiltinApp
	runAppArgs        []string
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
	runCmd               string // -e/-exec 的原始用户输入，仅解析一次
	keepOpen             bool
	useSTUN              bool
	stunSrv              string
	mqttServers          string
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
	useDNS               string
	appMuxListenMode     bool
	appMuxListenOn       string
	appMuxSocksMode      bool
	appMuxLinkAgent      bool
	runAppLink           string
	fileACL              string
	plainTransport       bool
	framedStdio          bool
	framedTCP            bool
	p2pReportURL         string
	featureModulesRun    []string
	Args                 []string
	natchecker           bool
	verbose              bool
	verboseWithTime      bool
	muxEnabled           bool
	muxLocalPort         string
	muxLocalListener     net.Listener
	dialreadTimeout      int
	outputLogFile        string
}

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

func AppExitCode(err error) (int, bool) {
	var exitErr *AppExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code, true
	}
	return 0, false
}

// AppNetcatConfigByArgs 解析给定的 []string 参数，生成 AppNetcatConfig
func AppNetcatConfigByArgs(logWriter io.Writer, argv0 string, args []string) (*AppNetcatConfig, error) {
	var swriter *misc.SwitchableWriter
	if sw, ok := logWriter.(*misc.SwitchableWriter); ok {
		// 复用，不再包一层
		swriter = sw
	} else {
		swriter = misc.NewSwitchableWriter(logWriter, true)
	}

	config := &AppNetcatConfig{
		LogWriter: swriter,
		Logger:    log.New(swriter, "", 0),
		ctx:       context.Background(),
	}

	// 创建一个自定义的 FlagSet，而不是使用全局的 flag.CommandLine
	// 设置 ContinueOnError 允许我们捕获错误而不是直接退出
	fs := flag.NewFlagSet("AppNetcatConfig", flag.ContinueOnError)
	fs.SetOutput(logWriter)

	// 定义命令行参数
	fs.StringVar(&config.proxyProt, "X", "", "proxy_protocol. Supported protocols are “5” (SOCKS v.5) and “connect” (HTTPS proxy).  If the protocol is not specified, SOCKS version 5 is used.")
	fs.StringVar(&config.proxyAddr, "x", "", "proxy_address. Classic: \"[options: -tls -psk] ip:port\"; URL: \"socks5://[user:pass@]host:port[?psk=key]\"; Chain: \"socks5://host1:port,https://host2:port\"")
	fs.StringVar(&config.proxyAddr2, "x2", "", "Proxy address (same format as -x). Only used if P2P connection fails.")
	fs.StringVar(&config.auth, "auth", "", "user:password for proxy")
	fs.BoolVar(&config.tlsEnabled, "tls", false, "Enable TLS connection")
	fs.BoolVar(&config.tlsServerMode, "tlsserver", false, "force as TLS server while connecting")
	fs.BoolVar(&config.tls10_forced, "tls10", false, "force negotiation to specify TLS version")
	fs.BoolVar(&config.tls11_forced, "tls11", false, "force negotiation to specify TLS version")
	fs.BoolVar(&config.tls12_forced, "tls12", false, "force negotiation to specify TLS version")
	fs.BoolVar(&config.tls13_forced, "tls13", false, "force negotiation to specify TLS version")
	fs.BoolVar(&config.tlsECCertEnabled, "tlsec", true, "enable TLS EC cert")
	fs.BoolVar(&config.tlsRSACertEnabled, "tlsrsa", false, "enable TLS RSA cert")
	fs.StringVar(&config.tlsSNI, "sni", "", "specify TLS SNI")
	fs.StringVar(&config.sslCertFile, "ssl-cert", "", "Specify SSL certificate file (PEM) for listening")
	fs.StringVar(&config.sslKeyFile, "ssl-key", "", "Specify SSL private key (PEM) for listening")
	fs.StringVar(&config.presharedKey, "psk", "", "Pre-shared key for deriving TLS certificate identity (anti-MITM) and for TCP/KCP encryption; when using -p2p, the P2P session key overrides this value.")
	fs.BoolVar(&config.showQRCode, "qr", false, "print a terminal QR code for -p2p passphrase or generated -psk .")
	fs.BoolVar(&config.autoPSK, "auto-psk", false, "Use MQTT/ECDHE to automatically derive shared encryption key")
	fs.BoolVar(&config.shadowStream, "ss", false, "TLS-free, lightweight, low-signature encrypted transport in P2P mode")
	fs.BoolVar(&config.enableCRLF, "C", false, "enable CRLF")
	fs.BoolVar(&config.listenMode, "l", false, "listen mode")
	fs.BoolVar(&config.proxyProtocolEnabled, "pp", false, "accept and strip PROXY protocol v1/v2 header on each accepted connection (strict). c.RemoteAddr()/LocalAddr() and ACL will see the real client address.")
	fs.BoolVar(&config.udpProtocol, "u", false, "use UDP protocol")
	fs.BoolVar(&config.useUNIXdomain, "U", false, "Specifies to use UNIX-domain sockets.")
	fs.BoolVar(&config.kcpEnabled, "kcp", false, "use UDP+KCP protocol, -u can be omitted")
	fs.BoolVar(&config.kcpSEnabled, "kcps", false, "kcp server mode")
	fs.StringVar(&config.localbind, "local", "", "ip:port")
	fs.BoolVar(&config.progressEnabled, "progress", false, "show transfer progress")
	fs.StringVar(&config.runCmd, "exec", "", builtinAppFlagUsage())
	fs.BoolVar(&config.keepOpen, "keep-open", false, "keep listening after client disconnects")
	fs.BoolVar(&config.useSTUN, "stun", false, "use STUN to discover public IP")
	fs.StringVar(&config.autoP2P, "p2p", "", "P2P session key (or @file). Auto try UDP/TCP via NAT traversal")
	fs.StringVar(&config.p2pReportURL, "p2p-report-url", "", "API for reporting P2P status")
	fs.BoolVar(&config.useMutilPath, "mp", false, "enable multipath(NOT IMPL)")
	fs.BoolVar(&config.useMQTTWait, "mqtt-wait", false, "wait for MQTT hello message before initiating P2P connection")
	fs.BoolVar(&config.useMQTTWait, "W", false, "alias for -mqtt-wait")
	fs.BoolVar(&config.useMQTTHello, "mqtt-hello", false, "send MQTT hello message before initiating P2P connection")
	fs.BoolVar(&config.useMQTTHello, "H", false, "alias for -mqtt-hello")
	fs.BoolVar(&config.useLAN, "lan", false, "use LAN broadcast discovery instead of STUN/MQTT for P2P (can combine with -W/-H)")
	fs.BoolVar(&config.useLANPassive, "lan-passive", false, "low-frequency LAN discovery mode for long-running responders (implies -lan)")
	fs.BoolVar(&config.p2pWithLanMode, "p2p-with-lan", false, "run normal P2P and LAN discovery concurrently")
	fs.BoolVar(&config.useIPv4, "4", false, "Forces to use IPv4 addresses only")
	fs.BoolVar(&config.useIPv6, "6", false, "Forces to use IPv4 addresses only")
	fs.StringVar(&config.useDNS, "dns", "", "set DNS Server")
	fs.BoolVar(&config.appMuxSocksMode, "socks5server", false, "(mux tunnel mode)socks5 server")
	fs.BoolVar(&config.appMuxLinkAgent, "linkagent", false, "(mux tunnel mode)dual proxy service")
	fs.StringVar(&config.runAppLink, "link", "", "(mux tunnel mode)\"<L-Config>;<R-Config>\" (e.g. mux link \"1080;1080\")")
	fs.StringVar(&config.fileACL, "acl", "", "ACL file for inbound/outbound connections")
	fs.BoolVar(&config.plainTransport, "plain", false, "use plain TCP/UDP without TLS/KCP/Encryption for P2P")
	fs.BoolVar(&config.framedStdio, "framed", false, "stdin/stdout is framed stream (2 bytes length prefix for each frame)")
	fs.BoolVar(&config.framedTCP, "framed-tcp", false, "tcp is framed stream (2 bytes length prefix for each frame)")
	fs.BoolVar(&config.tlsVerifyCert, "verify", false, "verify TLS certificate (client mode only)")
	fs.IntVar(&config.keepAlive, "keepalive", 0, "none 0 will enable keepalive feature")
	fs.BoolVar(&config.verbose, "v", true, "verbose output")
	fs.BoolVar(&config.muxEnabled, "mux", false, "Enable multiplexing protocol. Server mux mode")
	fs.StringVar(&config.muxLocalPort, "mux-l", "", "Client mux mode: local listen port or '-' for stdin/stdout")
	fs.IntVar(&config.dialreadTimeout, "w", 0, "timeout in seconds for dialing or idle reads (0 = disabled)")
	fs.StringVar(&config.outputLogFile, "log", "", "output log to file")

	fs.StringVar(&config.runCmd, "e", "", "alias for -exec")
	fs.BoolVar(&config.progressEnabled, "P", false, "alias for -progress")
	fs.BoolVar(&config.keepOpen, "k", false, "alias for -keep-open")
	fs.BoolVar(&config.appMuxListenMode, "socks5local", false, "(mux tunnel mode)local random port for remote socks5server")
	fs.StringVar(&config.appMuxListenOn, "socks5local-port", "", "(mux tunnel mode)local listen port for remote socks5server")
	fs.BoolVar(&config.natchecker, "nat-checker", false, "detect NAT type and public IP")

	//<----- Global flags
	fs.StringVar(&config.stunSrv, "stunsrv", strings.Join(easyp2p.STUNServers, ","), "STUN server list, comma-separated (e.g. stun1,stun2) or '@<file>' or 'URL<http:// or https://>' with one server per line")
	fs.StringVar(&config.mqttServers, "mqttsrv", strings.Join(easyp2p.MQTTBrokerServers, ","), "MQTT servers")
	fs.StringVar(&easyp2p.TopicExchange, "mqtt-nat-topic", easyp2p.TopicExchange, "")
	fs.IntVar(&easyp2p.PunchingShortTTL, "punch-short-ttl", easyp2p.PunchingShortTTL, "")
	fs.IntVar(&easyp2p.PunchingRandomPortCount, "punch-random-count", easyp2p.PunchingRandomPortCount, "")
	fs.IntVar(&secure.UdpOutputBlockSize, "udp-size", secure.UdpOutputBlockSize, "")
	fs.IntVar(&secure.KcpWindowSize, "kcp-window-size", secure.KcpWindowSize, "")
	fs.IntVar(&secure.KCPIdleTimeoutSecond, "kcp-timeout", secure.KCPIdleTimeoutSecond, "kcp idle timeout seconds (0 means no timeout)")
	fs.IntVar(&secure.KcpUpdateInterval, "kcp-update-interval", secure.KcpUpdateInterval, "KCP update interval in milliseconds")
	fs.StringVar(&secure.UdpKeepAlivePayload, "udp-ping-data", secure.UdpKeepAlivePayload, "")
	fs.IntVar(&secure.UDPIdleTimeoutSecond, "udp-timeout", secure.UDPIdleTimeoutSecond, "udp idle timeout seconds (0 means no timeout)")
	fs.StringVar(&VarmuxEngine, "mux-engine", VarmuxEngine, "yamux | smux")
	fs.IntVar(&VarMuxKeepAliveTimeout, "mux-timeout", VarMuxKeepAliveTimeout, "mux keepalive timeout seconds (0 means no timeout)")
	//----->

	// 解析传入的 args 切片
	// 注意：我们假设 args 已经不包含程序名 (os.Args[0])，所以直接传入
	err := fs.Parse(args)
	if err != nil {
		return nil, err // 解析错误直接返回
	}
	config.Args = fs.Args()
	if config.verbose {
		if config.verboseWithTime || config.keepOpen || isAppModeRequiredKeepOpen(config) || strings.HasPrefix(argv0, ":") {
			prefix := ""
			if argv0 != "" {
				prefix = fmt.Sprintf("[%s] ", argv0)
			}
			config.Logger = misc.NewLog(swriter, prefix, log.LstdFlags|log.Lmsgprefix)
			config.verboseWithTime = true
		}
	}

	if config.outputLogFile != "" {
		logFile, err := os.OpenFile(config.outputLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return nil, fmt.Errorf("failed to open log file %s: %w", config.outputLogFile, err)
		}
		swriter.SetOutput(logFile)
	}

	// 1. 初始化基本设置
	if err := firstInit(config); err != nil {
		return nil, err
	}

	// 2. 配置安全功能，如PSK和ACL
	err = configureSecurity(config)
	if err != nil {
		return nil, fmt.Errorf("security configuration failed: %w", err)
	}

	// 3. 配置内置应用程序模式（例如http服务器，socks5）
	if err := configureAppMode(config); err != nil {
		return nil, err
	}
	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}

	// 4. 从参数和标志确定网络类型、地址和P2P会话密钥
	network, host, port, P2PSessionKey, err := determineNetworkAndAddress(config)
	if err != nil && len(config.featureModulesRun) == 0 {
		return nil, fmt.Errorf("error determining network address: %w", err)
	}

	config.network = network
	config.host = host
	config.port = port
	config.p2pSessionKey = P2PSessionKey

	// plain-nc CLI 面已裁剪：裸直连与裸监听不再是入口；
	// listen/dial 机制保留为内置应用（:s5s 等）与 SOCKS5 客户端（-x）的宿主。
	// argv0 以 ":" 开头表示这是内置应用（如 :s5c）的嵌套配置解析，不受 CLI 面守卫约束。
	if !strings.HasPrefix(argv0, ":") {
		if config.listenMode && config.runApp == nil && !isEnabledMuxMode(config) {
			return nil, fmt.Errorf("plain TCP/UDP listen is removed; pair -l with -e \"<builtin-app>\" or -mux")
		}
		if isPlainDial(config) {
			return nil, fmt.Errorf("direct connect is removed; use -p2p <key> or -x <proxy> <host> <port>")
		}
	}

	// 5. 配置TLS、DNS、会话协商参数等
	if config.tlsSNI == "" {
		if config.listenMode {
			config.tlsSNI = "localhost"
		} else {
			config.tlsSNI = host
		}
	}
	configureDNS(config)
	swriter.Enable(config.verbose)
	config.connConfig, err = preinitNegotiationConfig(config)
	if err != nil {
		return nil, err
	}
	return config, nil
}

// RunParsed 以解析好的配置运行主执行管线，是 cobra 子命令的执行路径。
func RunParsed(console *misc.ConsoleIO, config *AppNetcatConfig) int {
	config.ConsoleMode = true
	ensureSignalHandler()
	return App_Netcat_main_withconfig(console, config)
}

var pprofOnce sync.Once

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

func App_Netcat_main_withconfig(console net.Conn, config *AppNetcatConfig) int {
	startPprofFromEnv(config)
	defer console.Close()
	if len(config.featureModulesRun) != 0 {
		return runFeatureModules(console, config)
	}

	if isLocalMuxMode(config) && config.muxLocalListener == nil && config.muxLocalPort != "-" {
		ln, err := prepareLocalListener(config.muxLocalPort)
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

func firstInit(ncconfig *AppNetcatConfig) error {
	easyp2p.MQTTBrokerServers = parseMultiItems(ncconfig.mqttServers, true)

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

	easyp2p.STUNServers = parseMultiItems(ncconfig.stunSrv, true)
	return nil
}

func isEnabledMuxMode(ncconfig *AppNetcatConfig) bool {
	return ncconfig.muxEnabled || ncconfig.muxLocalPort != ""
}

func isLocalMuxMode(ncconfig *AppNetcatConfig) bool {
	return isEnabledMuxMode(ncconfig) && ncconfig.muxLocalPort != ""
}

// isPlainDial 判断是否为已裁剪的裸直连形态：
// 既非 P2P 会话、非功能模块、非内置应用宿主，也没有代理（SOCKS5 客户端）。
func isPlainDial(ncconfig *AppNetcatConfig) bool {
	return ncconfig.p2pSessionKey == "" && !ncconfig.listenMode &&
		len(ncconfig.featureModulesRun) == 0 && !hasProxyConfig(ncconfig) && ncconfig.runApp == nil
}

func isAppModeRequiredKeepOpen(ncconfig *AppNetcatConfig) bool {
	if ncconfig.appMuxSocksMode ||
		ncconfig.appMuxLinkAgent ||
		ncconfig.appMuxListenMode || ncconfig.appMuxListenOn != "" ||
		ncconfig.runAppLink != "" ||
		ncconfig.muxLocalPort != "" {
		return true
	}
	return false
}

// configureAppMode 为内置应用程序设置命令参数
func configureAppMode(ncconfig *AppNetcatConfig) error {
	userSpecifiedRunCmd := ncconfig.runCmd != ""
	// 应用形态旗标直接结构化选中注册表席位与子参数，不再拼命令串。
	var appName string
	var appArgs []string
	appMode := false
	if ncconfig.appMuxSocksMode {
		appName, appArgs = ":mux", []string{"socks5"}
		ncconfig.useMQTTWait = true
		ncconfig.progressEnabled = true
		ncconfig.keepOpen = true
		appMode = true
	} else if ncconfig.appMuxLinkAgent {
		appName, appArgs = ":mux", []string{"linkagent"}
		ncconfig.useMQTTWait = true
		ncconfig.progressEnabled = true
		ncconfig.keepOpen = true
		appMode = true
	} else if ncconfig.runAppLink != "" {
		appName, appArgs = ":mux", []string{"link", ncconfig.runAppLink}
		ncconfig.useMQTTHello = true
		ncconfig.keepOpen = true
		appMode = true
	} else if ncconfig.appMuxListenMode || ncconfig.appMuxListenOn != "" {
		if ncconfig.appMuxListenOn == "" {
			ncconfig.appMuxListenOn = "0"
		}
		appName, appArgs = ":mux", []string{"-l", ncconfig.appMuxListenOn}
		ncconfig.useMQTTHello = true
		ncconfig.keepOpen = true
		appMode = true
	}

	if appMode && userSpecifiedRunCmd {
		// appMode（-linkagent等） 需要独占应用选择， 如果本来用户配置了-e，则有冲突
		ncconfig.Logger.Printf("Error: App modes (-socks5server, -linkagent, etc.) cannot be used with -e \n")
		return fmt.Errorf("app modes (-socks5server, -linkagent, etc.) cannot be used with -e")
	}

	var err error
	switch {
	case appMode:
		err = selectBuiltinApp(ncconfig, appName, appArgs)
	case ncconfig.runCmd != "":
		// -e 的用户输入在此切分一次；此后全链路只流转注册表席位与结构化参数。
		var args []string
		args, err = misc.ParseCommandLine(ncconfig.runCmd)
		switch {
		case err != nil:
			err = fmt.Errorf("error parsing command: %w", err)
		case len(args) == 0:
			err = fmt.Errorf("empty command")
		default:
			err = selectBuiltinApp(ncconfig, args[0], args[1:])
		}
	}
	if err != nil {
		if err != flag.ErrHelp {
			ncconfig.Logger.Printf("%v\n", err)
		}
		return err
	}

	xcommandline := ncconfig.proxyAddr
	if ncconfig.proxyAddr2 != "" {
		xcommandline = ncconfig.proxyAddr2
		ncconfig.fallbackRelayMode = true
	}
	if xcommandline != "" {
		if IsProxyURLFormat(xcommandline) {
			// URL 格式: socks5://user:pass@host:port,https://host2:port2
			parts := splitProxyChain(xcommandline)
			if len(parts) == 1 {
				// 单跳 URL，转为 ProxyClientConfig 保持兼容
				xconfig, err := ParseProxyURL(ncconfig.LogWriter, parts[0])
				if err != nil {
					ncconfig.Logger.Printf("Error parse proxy URL: %v\n", err)
					return fmt.Errorf("error parse proxy URL: %w", err)
				}
				ncconfig.arg_proxyc_Config = xconfig
			} else {
				// 多跳链式代理
				chainClient, err := ParseProxyChainURL(ncconfig.LogWriter, xcommandline)
				if err != nil {
					ncconfig.Logger.Printf("Error parse proxy chain: %v\n", err)
					return fmt.Errorf("error parse proxy chain: %w", err)
				}
				ncconfig.arg_proxyc_Client = chainClient
			}
		} else {
			// 旧格式: -x "ip:port" 或 -x "-tls -psk key ip:port"
			xconfig, err := ProxyClientConfigByCommandline(ncconfig.LogWriter, ncconfig.proxyProt, ncconfig.auth, xcommandline)
			if err != nil {
				if err != flag.ErrHelp {
					ncconfig.Logger.Printf("Error init proxy config: %v\n", err)
				}
				if errors.Is(err, flag.ErrHelp) {
					return err
				}
				return fmt.Errorf("error init proxy config: %w", err)
			}
			ncconfig.arg_proxyc_Config = xconfig
		}
	}
	if ncconfig.natchecker {
		ncconfig.featureModulesRun = append(ncconfig.featureModulesRun, "nat-checker")
	}
	return nil
}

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

// determineNetworkAndAddress 解析网络协议、主机、端口和P2P密钥
func determineNetworkAndAddress(ncconfig *AppNetcatConfig) (network, host, port, P2PSessionKey string, err error) {
	if ncconfig.kcpEnabled || ncconfig.kcpSEnabled {
		ncconfig.udpProtocol = true
	}
	if ncconfig.udpProtocol {
		network = "udp"
	} else if ncconfig.useUNIXdomain {
		network = "unix"
	} else {
		network = "tcp"
	}
	if network != "unix" {
		if ncconfig.useIPv4 {
			network += "4"
		} else if ncconfig.useIPv6 {
			network += "6"
		}
	}

	if ncconfig.localbind != "" {
		localbindIP, _, err := net.SplitHostPort(ncconfig.localbind)
		if err != nil {
			return network, "", "", "", fmt.Errorf("invalid local bind address: %v", err)
		}
		ncconfig.localbindIP = localbindIP
	}

	switch len(ncconfig.Args) {
	case 2:
		host, port = ncconfig.Args[0], ncconfig.Args[1]
	case 1:
		if ncconfig.listenMode {
			port = ncconfig.Args[0]
		} else if ncconfig.useUNIXdomain {
			port = ncconfig.Args[0]
		} else {
			return network, "", "", "", fmt.Errorf("invalid arguments")
		}
	case 0:
		if ncconfig.listenMode && ncconfig.localbind != "" {
			host, port, err = net.SplitHostPort(ncconfig.localbind)
			if err != nil {
				return network, "", "", "", fmt.Errorf("invalid local address %q: %v", ncconfig.localbind, err)
			}
		} else if ncconfig.autoP2P != "" {
			ncconfig.listenMode = false
			P2PSessionKey = ncconfig.autoP2P
			if ncconfig.useLANPassive {
				ncconfig.useLAN = true
			}
			if ncconfig.useLAN {
				if ncconfig.udpProtocol {
					network = "udp4"
				} else {
					network = "tcp4"
				}
			} else {
				network = "any"
				if ncconfig.udpProtocol {
					network = "udp"
				}
				if ncconfig.useIPv4 {
					network += "4"
				} else if ncconfig.useIPv6 {
					network += "6"
				}
			}
			if strings.HasPrefix(P2PSessionKey, "@") {
				P2PSessionKey, err = secure.ReadPSKFile(P2PSessionKey)
				if err != nil {
					return network, "", "", "", fmt.Errorf("error reading PSK file: %w", err)
				}
			}
			if P2PSessionKey == "." {
				P2PSessionKey, err = secure.GenerateSecureRandomString(22)
				if err != nil {
					return network, "", "", "", fmt.Errorf("generate P2P session key failed: %w", err)
				}
				ncconfig.Logger.Printf("Keep this key secret! It is used to establish the secure P2P tunnel: %s\n", P2PSessionKey)
			} else if secure.IsWeakPassword(P2PSessionKey) {
				return network, "", "", "", fmt.Errorf("weak password detected")
			}
			if ncconfig.showQRCode {
				printPassphraseQRCode(ncconfig.LogWriter, "P2P passphrase QR:", P2PSessionKey)
			}
			if !ncconfig.plainTransport {
				//没-plain的情况，P2P默认启用kcp tls
				if ncconfig.udpProtocol {
					ncconfig.kcpEnabled = true
				}
				ncconfig.tlsEnabled = true
				ncconfig.presharedKey = P2PSessionKey
				if ncconfig.shadowStream {
					ncconfig.MQTTHelloPayload.SetControlValue("cs", "ss")
				} else {
					ncconfig.MQTTHelloPayload.SetControlValue("cs", "tls")
				}
				if isLocalMuxMode(ncconfig) {
					ncconfig.MQTTHelloPayload.SetControlValue("mux", "1")
					if ncconfig.useLAN {
						ncconfig.MQTTHelloPayload.SetControlValue("lan", "1")
					}
				}
			}
			if isTLSEnabled(ncconfig) {
				if ncconfig.presharedKey == "" {
					ncconfig.presharedKey = P2PSessionKey
				}
			}

			if hasProxyConfig(ncconfig) {
				if ncconfig.arg_proxyc_Client != nil {
					return network, "", "", "", fmt.Errorf("proxy chain is not supported with p2p mode")
				}
				if ncconfig.arg_proxyc_Config.Prot != "socks5" {
					return network, "", "", "", fmt.Errorf("only allow socks5 proxy with p2p")
				}
				if strings.HasPrefix(network, "tcp") {
					return network, "", "", "", fmt.Errorf("only allow socks5 proxy with p2p udp mode")
				}
			}
		} else {
			return network, "", "", "", fmt.Errorf("not enough arguments")
		}
	default:
		return network, "", "", "", fmt.Errorf("too many arguments")
	}

	return network, host, port, P2PSessionKey, nil
}

// configureDNS 如果指定，则设置DNS解析器，并为Android提供默认值
func configureDNS(ncconfig *AppNetcatConfig) {
	if ncconfig.useDNS != "" {
		setDns(ncconfig.useDNS, ncconfig.localbindIP)
	} else if isAndroid() {
		googleDNS := "8.8.8.8:53"
		if ncconfig.localbindIP != "" {
			ip := net.ParseIP(ncconfig.localbindIP)
			if ip != nil && ip.To16() != nil {
				googleDNS = "[2001:4860:4860::8888]:53"
			}
		}
		setDns(googleDNS, ncconfig.localbindIP)
	}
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

	logDiscard := misc.NewLog(io.Discard, "[UDPSession] ", log.LstdFlags|log.Lmsgprefix)
	usessListener, err := netx.NewUDPSessionListener(uconn, 65535, logDiscard)
	if err != nil {
		ncconfig.Logger.Printf("Error NewUDPSessionListener: %v\n", err)
		return 1
	}
	defer usessListener.Close()

	if ncconfig.keepOpen {
		stats_in := misc.NewProgressStats()
		stats_out := misc.NewProgressStats()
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
		stats_in := misc.NewProgressStats()
		stats_out := misc.NewProgressStats()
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

	stunStart := time.Now()
	Addresses, allSTUNResults, err := easyp2p.DetectNATAddressInfo(networksToTryStun, ncconfig.localbind, nil, io.Discard)
	stunElapsed := time.Since(stunStart).Truncate(time.Millisecond)
	if len(allSTUNResults) > 0 && len(Addresses) > 0 {
		for _, r := range allSTUNResults {
			srv := strings.TrimPrefix(easyp2p.STUNServers[r.Index], "udp://")
			srv = strings.TrimPrefix(srv, "tcp://")
			if r.Err != nil {
				ncconfig.Logger.Printf("%s://%s\t(failed, elapsed %s)\n", r.Network, srv, r.Elapsed)
			}
		}

		succeeded := 0
		for _, r := range allSTUNResults {
			srv := strings.TrimPrefix(easyp2p.STUNServers[r.Index], "udp://")
			srv = strings.TrimPrefix(srv, "tcp://")
			if r.Err == nil {
				succeeded += 1
				ncconfig.Logger.Printf("%s://%s\t(elapsed %s)\n", r.Network, srv, r.Elapsed)
				ncconfig.Logger.Printf("    %s -> %s -> %s\n", r.Local, r.Nat, r.Remote)
			}
		}

		ncconfig.Logger.Printf("\n")
		ncconfig.Logger.Printf("NAT Summary (%d STUN servers, %d answers, elapsed %s)\n", len(easyp2p.STUNServers), succeeded, stunElapsed)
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

func isTLSEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.tlsServerMode || ncconfig.tlsEnabled || ncconfig.tls10_forced || ncconfig.tls11_forced || ncconfig.tls12_forced || ncconfig.tls13_forced
}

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

func showProgressView(v progressDisplayView, statsIn, statsOut *misc.ProgressStats, done chan bool, wg *sync.WaitGroup) {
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
							misc.FormatBytes(in.TotalBytes), in.TotalBytes, misc.FormatBytes(int64(in.SpeedBps)),
							misc.FormatBytes(out.TotalBytes), out.TotalBytes, misc.FormatBytes(int64(out.SpeedBps)),
							connCount,
							h, m, s,
						)
					} else if connCount == 1 {
						fmt.Fprintf(v.LogWriter,
							"IN: %s (%d bytes), %s/s | OUT: %s (%d bytes), %s/s | %02d:%02d:%02d\r",
							misc.FormatBytes(in.TotalBytes), in.TotalBytes, misc.FormatBytes(int64(in.SpeedBps)),
							misc.FormatBytes(out.TotalBytes), out.TotalBytes, misc.FormatBytes(int64(out.SpeedBps)),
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
						misc.FormatBytes(in.TotalBytes), in.TotalBytes, misc.FormatBytes(int64(in.SpeedBps)),
						misc.FormatBytes(out.TotalBytes), out.TotalBytes, misc.FormatBytes(int64(out.SpeedBps)),
						h, m, s,
					)
				}
				return
			}
		}
	}()
}

func showProgress(ncconfig *AppNetcatConfig, statsIn, statsOut *misc.ProgressStats, done chan bool, wg *sync.WaitGroup) {
	showProgressView(progressDisplayView{
		LogWriter: ncconfig.LogWriter,
		Ready:     func() bool { return ncconfig.sessionReady },
		ConnCount: func() int32 { return atomicLoadConnectionCount(ncconfig) },
	}, statsIn, statsOut, done, wg)
}

func atomicLoadConnectionCount(ncconfig *AppNetcatConfig) int32 {
	return atomic.LoadInt32(&ncconfig.goroutineConnectionCounter)
}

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
func copyWithProgress(ncconfig *AppNetcatConfig, dst io.Writer, src io.Reader, blocksize int, bufferedReader bool, stats *misc.ProgressStats, readIdleTimeout int) error {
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

func copyCharDeviceWithProgress(ncconfig *AppNetcatConfig, dst io.Writer, src io.Reader, stats *misc.ProgressStats) {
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

func handleMuxChannelConnection(console net.Conn, ncconfig *AppNetcatConfig, channel net.Conn, stats_in, stats_out *misc.ProgressStats) int {
	nconn := &secure.NegotiatedConn{
		Config:     secure.NewNegotiationConfig(),
		ConnLayers: []net.Conn{channel},
		TopLayer:   channel,
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

func handleNegotiatedConnection(console net.Conn, ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, stats_in, stats_out *misc.ProgressStats) int {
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

func handleSingleConnection(console net.Conn, ncconfig *AppNetcatConfig, conn net.Conn) int {
	stats_in := misc.NewProgressStats()
	stats_out := misc.NewProgressStats()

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

func handleConnection(console net.Conn, ncconfig *AppNetcatConfig, cfg *secure.NegotiationConfig, conn net.Conn, stats_in, stats_out *misc.ProgressStats) int {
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

func handleP2PConnection(console net.Conn, ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, stats_in *misc.ProgressStats, stats_out *misc.ProgressStats) int {
	ctrlPayload := easyp2p.HelloPayloadFromString(nconn.MQTTHelloCtrlPayload)

	muxVal, _ := ctrlPayload.GetControlValue("mux")

	if isEnabledMuxMode(ncconfig) || muxVal == "1" {
		return handleMuxConnection(console, ncconfig, nconn, stats_in, stats_out)
	}

	return handleNegotiatedConnection(console, ncconfig, nconn, stats_in, stats_out)
}

type NetcatMuxStreamHandler func(client, server net.Conn)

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

func handleMuxConnection(console net.Conn, ncconfig *AppNetcatConfig, conn net.Conn, stats_in, stats_out *misc.ProgressStats) int {
	defer conn.Close()
	isClient := false
	if isLocalMuxMode(ncconfig) {
		isClient = true
		if ncconfig.muxLocalListener == nil && ncconfig.muxLocalPort != "-" {
			ln, err := prepareLocalListener(ncconfig.muxLocalPort)
			if err != nil {
				ncconfig.Logger.Printf("Error starting local mux listener on %s: %v\n", ncconfig.muxLocalPort, err)
				return 1
			}
			ncconfig.muxLocalListener = ln
		}
	}

	session, err := createMuxSession(VarmuxEngine, conn, isClient)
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

func isKCPEnabled(ncconfig *AppNetcatConfig) bool {
	return ncconfig.udpProtocol && (ncconfig.kcpEnabled || ncconfig.kcpSEnabled)
}

func firstSuccessfulSTUNResult(results []*easyp2p.STUNResult) (*easyp2p.STUNResult, error) {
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
		if result.Index < 0 || result.Index >= len(easyp2p.STUNServers) {
			return nil, fmt.Errorf("STUN result server index %d is out of range", result.Index)
		}
		return result, nil
	}
	if len(failures) > 0 {
		return nil, fmt.Errorf("all STUN servers failed: %w", errors.Join(failures...))
	}
	return nil, fmt.Errorf("no STUN results returned")
}

func ShowPublicIP(ncconfig *AppNetcatConfig, network, bind string) error {
	results, err := easyp2p.GetPublicIPs(network, bind, 3500*time.Millisecond, false, nil)
	if err != nil {
		return err
	}
	result, err := firstSuccessfulSTUNResult(results)
	if err != nil {
		return err
	}

	ncconfig.Logger.Printf("Public Address: %s (via %s)\n", result.Nat, easyp2p.STUNServers[result.Index])
	return nil
}

func setDns(dnsServer string, localIP string) {
	// 确保端口存在
	if strings.Contains(dnsServer, ":") {
		if _, _, err := net.SplitHostPort(dnsServer); err != nil {
			dnsServer = net.JoinHostPort(dnsServer, "53")
		}
	} else {
		dnsServer = net.JoinHostPort(dnsServer, "53")
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: time.Second * 5,
			}

			// 如果指定了本地IP，就绑定
			if localIP != "" {
				ip := net.ParseIP(localIP)
				if ip != nil {
					if strings.HasPrefix(network, "udp") {
						d.LocalAddr = &net.UDPAddr{IP: ip}
					} else if strings.HasPrefix(network, "tcp") {
						d.LocalAddr = &net.TCPAddr{IP: ip}
					}
				}
			}

			return d.DialContext(ctx, network, dnsServer)
		},
	}
}

func isAndroid() bool {
	return runtime.GOOS == "android"
}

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
