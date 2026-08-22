package apps

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
	"github.com/xtaci/smux"
)

// DefaultVarMuxKeepAliveTimeout 是 mux 会话 keep-alive 超时的默认秒数。
const DefaultVarMuxKeepAliveTimeout = 30

// DefaultMuxEngine 多路复用引擎的默认值（ADR-0004 定于 smux）。
const DefaultMuxEngine = "smux"

// GlobalPortRegistry 是跨会话端口预占注册表——唯一的故意全局量：
// linkagent 抢占/接管本地监听端口的裁决必须跨会话可见，
// 其余会话状态一律收进每会话配置（12 号票去全局化）。
var GlobalPortRegistry sync.Map

// PortOwner 是 GlobalPortRegistry 的登记项：端口持有者指纹与其监听句柄
// （抢占时以关闭 Listener 的方式驱逐旧会话）。
type PortOwner struct {
	OwnerID  string       // 客户端指纹
	Listener net.Listener // 监听句柄
}

// AppMuxConfig 是 :mux（多路复用应用）的运行配置，AppMode 决定形态：
// listen（-l 监听）/ link（链路隧道）/ socks5（隧道内服务端）/
// linkagent（链路隧道常驻端）。
type AppMuxConfig struct {
	Logger                  *log.Logger
	Engine                  string // mux 引擎（smux，ADR-0004）
	AppMode                 string // listen / link / socks5 / linkagent
	Port                    string // listen 形态的监听端口
	LinkLocalConf           string // link 形态的 L 配置（本端 s5:// 监听）
	LinkRemoteConf          string // link 形态的 R 配置（对端监听，none 表示不开）
	AccessCtrl              *acl.ACL
	KeepAliveTimeout        int
	LastListenAddress       string             // -l 0 随机端口的记忆（每会话重绑复用）
	LinkAgentUpstreamConfig *ProxyClientConfig // linkagent 的隧道上游代理
	LinkAgentDNSForward     string             // linkagent 的 DNS UDP→TCP 转发目标（host:port）
}

// MuxSessionConfig 是单条连接上的 :mux 会话：应用配置 + 该连接。
type MuxSessionConfig struct {
	AppMuxConfig
	SessionConn net.Conn
}

// ChanError 是 streamCopy 回传的错误及其方向编号。
type ChanError struct {
	id  int
	err error
}

// muxListener 把 mux 会话适配为 net.Listener：Accept 取对端打开的新流。
type muxListener struct {
	session interface{}
	raddr   string
	laddr   string
}

// newMuxListener 构造 mux 会话的 listener 适配。
func newMuxListener(session interface{}) *muxListener {
	return &muxListener{
		session: session,
		raddr:   muxSessionRemoteAddr(session),
		laddr:   muxSessionLocalAddr(session),
	}
}

func (m *muxListener) Accept() (net.Conn, error) {
	var stream net.Conn
	var err error

	switch s := m.session.(type) {
	case *yamux.Session:
		stream, err = s.Accept()
	case *smux.Session:
		stream, err = s.AcceptStream()
	default:
		return nil, fmt.Errorf("unknown session type")
	}
	if err != nil {
		return nil, err
	}

	return newStreamWrapper(stream, m.raddr, m.laddr), nil
}

func (m *muxListener) Close() error {
	switch s := m.session.(type) {
	case *yamux.Session:
		return s.Close()
	case *smux.Session:
		return s.Close()
	default:
		return fmt.Errorf("unknown session type")
	}
}

func (m *muxListener) Addr() net.Addr {
	return netx.DummyAddr("mux")
}

// streamWrapper 给 mux 流挂上可读的本地/远端占位地址。
type streamWrapper struct {
	net.Conn
	raddr string
	laddr string
}

// newStreamWrapper 构造流包装（空地址以 local/remote 兜底）。
func newStreamWrapper(conn net.Conn, remoteAddr, localAddr string) *streamWrapper {
	if remoteAddr == "" {
		remoteAddr = "remote"
	}
	if localAddr == "" {
		localAddr = "local"
	}
	return &streamWrapper{
		Conn:  conn,
		raddr: remoteAddr,
		laddr: localAddr,
	}
}

func (s *streamWrapper) CloseWrite() error {
	return s.Conn.Close()
}

func (s *streamWrapper) LocalAddr() net.Addr {
	return netx.DummyAddr(s.laddr)
}

func (s *streamWrapper) RemoteAddr() net.Addr {
	return netx.DummyAddr(s.raddr)
}

func (s *streamWrapper) SetDeadline(t time.Time) error {
	return s.Conn.SetDeadline(t)
}

func (s *streamWrapper) SetReadDeadline(t time.Time) error {
	return s.Conn.SetReadDeadline(t)
}

func (s *streamWrapper) SetWriteDeadline(t time.Time) error {
	return s.Conn.SetWriteDeadline(t)
}

// streamCopy 单向拷贝：结束后对支持半关闭的一端收尾，并回传方向编号与错误。
func streamCopy(dst io.WriteCloser, src io.Reader, errCh chan<- ChanError, id int) {
	type closeWriter interface {
		CloseWrite() error
	}
	_, err := io.Copy(dst, src)
	if tcpConn, ok := dst.(closeWriter); ok {
		tcpConn.CloseWrite()
	}
	errCh <- ChanError{id: id, err: err}
}

// bidirectionalCopy 双向桥接：任一方向结束即给另一方向 30 秒收尾窗口
// （半关闭语义下常能无感排空），随后整体结束。
func bidirectionalCopy(local io.ReadWriteCloser, stream io.ReadWriteCloser) {
	errCh := make(chan ChanError, 2)
	go streamCopy(stream, local, errCh, 1)
	go streamCopy(local, stream, errCh, 2)
	<-errCh // 等第一个方向结束
	// 给另一个方向最多30秒完成
	if conn, ok := stream.(net.Conn); ok {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	if conn, ok := local.(net.Conn); ok {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	<-errCh // 等第二个方向
}

// 一行注册：:mux 的连接分发经注册表生效（linkagent/link 形态的预初始化
// 与 L;R 配置解析归 NewP2PConfig 结构化所有）。
func init() {
	registerBuiltinApp(&BuiltinApp{
		Name: ":mux",
		Spawn: func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats) {
			App_mux_main_withconfig(pipeConn, ncconfig.runAppConfig.(*AppMuxConfig))
		},
	})
}

// buildMuxLinkConfig 组装链路隧道的 :mux link 配置：link 为 L;R 配置串
// （或本地端口的简写），逗号分隔与单段（缺省对端 none）形态兼容，
// 两段各自经 normalizeLinkConf 规整校验——L;R 是与对端协商的领域配置
// 格式，解析行为保持不动。
func buildMuxLinkConfig(logWriter io.Writer, link string) (*AppMuxConfig, error) {
	config := newMuxAppConfig(logWriter)
	config.AppMode = "link"

	fullStr := strings.ReplaceAll(link, ",", ";")
	parts := strings.Split(fullStr, ";")
	if len(parts) != 2 {
		if len(parts) == 1 {
			parts = append(parts, "none")
		} else {
			return nil, fmt.Errorf("invalid link config. usage: mux link L;R")
		}
	}
	confL, err := normalizeLinkConf(parts[0])
	if err != nil {
		return nil, err
	}
	confR, err := normalizeLinkConf(parts[1])
	if err != nil {
		return nil, err
	}
	config.LinkLocalConf = confL
	config.LinkRemoteConf = confR
	return config, nil
}

// newMuxLinkAgentConfig 组装链路隧道常驻端（linkagent）的 :mux 配置。
// 上游代理与 DNS 转发（LinkAgentUpstreamConfig / LinkAgentDNSForward）
// 由调用方按需以结构化字段补充。
func newMuxLinkAgentConfig(logWriter io.Writer) *AppMuxConfig {
	config := newMuxAppConfig(logWriter)
	config.AppMode = "linkagent"
	return config
}

// newMuxAppConfig 构造引擎与 keep-alive 为默认值的 :mux 配置基底。
func newMuxAppConfig(logWriter io.Writer) *AppMuxConfig {
	return &AppMuxConfig{
		Logger:           termout.NewLog(logWriter, "[:mux] ", log.LstdFlags|log.Lmsgprefix),
		Engine:           DefaultMuxEngine,
		KeepAliveTimeout: DefaultVarMuxKeepAliveTimeout,
	}
}

// normalizeLinkConf 规整单段 link 配置：纯数字视为本地端口简写
// （等价 s5://0.0.0.0:port），非数字原样保留；一律经 parseLinkConfig
// 校验合法性。
func normalizeLinkConf(conf string) (string, error) {
	conf = strings.TrimSpace(conf)

	// 判断是否全部为数字
	if _, err := strconv.Atoi(conf); err == nil {
		// 是纯端口号，等价于 0.0.0.0 上的本地 SOCKS5 监听
		conf = fmt.Sprintf("s5://0.0.0.0:%s", conf)
	}

	_, _, _, err := parseLinkConfig(conf) //校验
	if err != nil {
		return "", err
	}

	// 不是纯端口，原样返回
	return conf, nil
}

// App_mux_main_withconfig 是 :mux 应用主体：按 AppMode 分发会话处理。
func App_mux_main_withconfig(conn net.Conn, config *AppMuxConfig) {
	defer conn.Close()

	cfg := MuxSessionConfig{
		AppMuxConfig: *config,
		SessionConn:  conn,
	}

	err := handleMuxSession(&cfg)
	if err != nil && !isExpectedMuxClose(err) {
		config.Logger.Printf(":mux: %v\n", err)
	}
}

// isExpectedMuxClose 判断错误是否为会话正常关闭（不作为异常记日志）。
func isExpectedMuxClose(err error) bool {
	if err == nil {
		return false
	}
	if isExpectedNetClose(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "mux session closed") ||
		strings.Contains(msg, "link session closed") ||
		strings.Contains(msg, "linkagent session closed") ||
		strings.Contains(msg, "forward session closed") ||
		strings.Contains(msg, "session shutdown") ||
		strings.Contains(msg, "session closed")
}

// handleMuxSession 按形态分派：listen / link / socks5 / linkagent。
func handleMuxSession(cfg *MuxSessionConfig) error {
	switch cfg.AppMode {
	case "listen":
		return handleListenMode(cfg, nil, nil)
	case "link":
		return handleLinkMode(cfg)
	case "socks5":
		return handleSocks5uMode(cfg)
	case "linkagent":
		return handleLinkAgentMode(cfg)
	default:
		return fmt.Errorf("unsupported app mode: %s", cfg.AppMode)
	}
}

// -----------------------------------------------------------------------------
// Link Logic Implementation
// -----------------------------------------------------------------------------

// parseLinkConfig 解析单个 Link 配置 (L 或 R)
// 修改说明: 确保 params 始终不为 nil，支持 none?param=val 格式
func parseLinkConfig(conf string) (string, string, url.Values, error) {
	// 创建一个空的 Values，防止返回 nil 导致调用方 .Get() panic
	safeParams := make(url.Values)

	if conf == "none" {
		return "none", "", safeParams, nil
	}

	// 支持 "none?outbound_bind=x.x.x.x" 这种写法
	if strings.HasPrefix(conf, "none?") {
		parts := strings.SplitN(conf, "?", 2)
		if len(parts) == 2 {
			q, err := url.ParseQuery(parts[1])
			if err != nil {
				return "", "", nil, fmt.Errorf("invalid none query: %v", err)
			}
			return "none", "", q, nil
		}
		// 只有 none? 但没有参数
		return "none", "", safeParams, nil
	}

	u, err := url.Parse(conf)
	if err != nil {
		return "", "", nil, err
	}

	rawScheme := u.Scheme
	baseScheme := rawScheme
	useTLS := false

	// 支持 x+tls / f+tls / raw+tls
	if strings.Contains(rawScheme, "+") {
		parts := strings.Split(rawScheme, "+")
		baseScheme = parts[0]
		for _, p := range parts[1:] {
			if p == "tls" {
				useTLS = true
			} else {
				return "", "", nil, fmt.Errorf("unknown scheme modifier '+%s'", p)
			}
		}
	}

	// "s5" -> 本地 SOCKS5 监听
	// "none" -> no operation (but might carry params)
	if baseScheme != "s5" && baseScheme != "none" {
		return "", "", nil, fmt.Errorf("unknown scheme '%s', use s5://", baseScheme)
	}

	user := u.User.Username()
	pass, _ := u.User.Password()

	q := u.Query()
	q.Set("_user", user)
	q.Set("_password", pass)

	if useTLS {
		q.Set("_tls", "1")
	}

	return baseScheme, u.Host, q, nil
}

// linkRuntimeConfig 保存预处理后的运行参数
// 这里的字段是从 url.Values 解析出来的，用于 runLinkListener 直接使用
type linkRuntimeConfig struct {
	UseTLS     bool
	NtConfig   *secure.NegotiationConfig
	Username   string
	Password   string
	ProxyProto string // "" 关闭；"v2" 在 stream OK 后注入 PROXY v2 头给对端透传到目标业务
}

// setupLinkRuntimeConfig 负责在 Accept 之前完成所有配置分析、TLS加载和参数校验
// 如果这一步返回 nil error，说明配置完全可用，可以放心地回复 OK
func setupLinkRuntimeConfig(muxcfg *MuxSessionConfig, scheme string, params url.Values, ln net.Listener) (*linkRuntimeConfig, error) {
	cfg := &linkRuntimeConfig{}
	var err error
	var cert *tls.Certificate

	// 1. TLS 配置分析
	if params.Get("_tls") == "1" {
		cfg.UseTLS = true
		cfg.NtConfig = secure.NewNegotiationConfig()
		cfg.NtConfig.Label = "[link-tls]"
		cfg.NtConfig.IsClient = false
		cfg.NtConfig.SecureLayer = "tls"
		cfg.NtConfig.KeepAlive = 0
		sslCertFile := params.Get("cert")
		sslKeyFile := params.Get("key")
		if len(sslCertFile) > 0 && len(sslKeyFile) > 0 {
			cert, err = secure.LoadCertificate(sslCertFile, sslKeyFile)
		} else {
			cert, err = secure.GenerateECDSACertificate("link-tls", "")
		}
		if err != nil {
			return nil, fmt.Errorf("failed to load/generate TLS certificate: %v", err)
		}
		cfg.NtConfig.Certs = []tls.Certificate{*cert}
	}

	// 通用参数：PROXY protocol 注入开关。仅支持 "v2"
	if pp := params.Get("pp"); pp != "" {
		if pp != "v2" {
			return nil, fmt.Errorf("invalid pp value '%s', only 'v2' is supported", pp)
		}
		cfg.ProxyProto = pp
	}

	// 2. Scheme 特定配置分析
	switch scheme {
	case "s5":
		cfg.Username = params.Get("_user")
		cfg.Password = params.Get("_password")
		muxcfg.Logger.Printf("[link-s5] Listening on %s\n", ln.Addr().String())
	}

	return cfg, nil
}

// runLinkListener 核心运行循环
// 注意：现在它接收预处理好的 *linkRuntimeConfig，不再进行配置解析
func runLinkListener(muxcfg *MuxSessionConfig, session interface{}, ln net.Listener, scheme string, rtConfig *linkRuntimeConfig, doneChan <-chan struct{}) error {
	defer ln.Close()

	s5config := Socks5uConfig{
		Logger:     muxcfg.Logger,
		Username:   rtConfig.Username,
		Password:   rtConfig.Password,
		AccessCtrl: muxcfg.AccessCtrl,
	}

	// 监听 doneChan (Session 死则 Listener 死)
	go func() {
		<-doneChan
		ln.Close()
	}()

	handleConn := func(c net.Conn) {
		// tls处理
		var keyingMaterial [32]byte
		if rtConfig.UseTLS {
			nconn, err := secure.DoNegotiation(rtConfig.NtConfig, c, io.Discard)
			if err != nil {
				muxcfg.Logger.Println("[link-s5] TLS negotiation failed:", err)
				c.Close()
				return
			}
			copy(keyingMaterial[:], nconn.KeyingMaterial[:])
			c = nconn
		}

		defer c.Close()

		stream, err := openMuxStream(session)
		if err != nil {
			if !isExpectedMuxClose(err) {
				muxcfg.Logger.Println("mux Open failed:", err)
			}
			return
		}
		streamWithCloseWrite := newStreamWrapper(stream, muxSessionRemoteAddr(session), muxSessionLocalAddr(session))
		defer streamWithCloseWrite.Close()

		// s5://：由 ServeProxyOnTunnel 与本地应用完成 SOCKS5 握手
		var proxyHeader []byte
		if rtConfig.ProxyProto == "v2" {
			proxyHeader = BuildProxyV2HeaderFromConns(c)
			if proxyHeader == nil {
				muxcfg.Logger.Printf("[link] pp=v2: skip header (non-TCP addr): %s -> %s", c.RemoteAddr(), c.LocalAddr())
			}
		}

		ServeProxyOnTunnel(&s5config, c, keyingMaterial, streamWithCloseWrite, proxyHeader)
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if isExpectedMuxClose(err) {
				return nil
			}
			select {
			case <-doneChan:
				return nil
			default:
				return fmt.Errorf("listener accept failed: %v", err)
			}
		}

		go handleConn(conn)
	}
}

// runLinkSessionWithHandshake 是 link 形态的客户端（L 端）握手与运行：
// 解析 L;R 配置 → 携带 peer_active/peer_pp/owner 参数发送 R 配置 →
// 等待 ACK 并校验 caps → 建立 mux 会话，两侧各自进入 listener/accept 循环。
func runLinkSessionWithHandshake(cfg *MuxSessionConfig, lConf string, rConf string) error {
	// 提前解析 Local Config
	lScheme, lHost, lParams, err := parseLinkConfig(lConf)
	if err != nil {
		return fmt.Errorf("local config parse error: %v", err)
	}
	// 同时解析 R-Config（用来知道对端 listener 是否启用 pp=v2）
	_, _, rParams, err := parseLinkConfig(rConf)
	if err != nil {
		return fmt.Errorf("remote config parse error: %v", err)
	}

	localActive := "0"
	if lScheme != "none" {
		localActive = "1"
	}

	sendConf := rConf
	separator := "?"
	if strings.Contains(sendConf, "?") {
		separator = "&"
	}
	sendConf += fmt.Sprintf("%speer_active=%s", separator, localActive)
	separator = "&"

	// 若本端（L）开了 pp=v2，需告知对端"我会发 PROXY v2 头"，对端作为 dialer 才会读
	if lParams.Get("pp") == "v2" {
		sendConf += fmt.Sprintf("%speer_pp=v2", separator)
	}

	if !strings.HasPrefix(rConf, "none") {
		// 追加 owner 参数
		fingerprint := GenerateNetworkFingerprint(cfg.SessionConn.LocalAddr().String())
		sendConf += fmt.Sprintf("%sowner=%s", separator, fingerprint)
	}
	sendConf += "\n"
	// -------------------------------------------------------------

	cfg.Logger.Printf("[link] Sending R-Config: %s", strings.TrimSpace(sendConf))
	if _, err := cfg.SessionConn.Write([]byte(sendConf)); err != nil {
		return fmt.Errorf("failed to send remote config: %v", err)
	}

	cfg.Logger.Printf("[link] Waiting for Remote ACK...")

	// 2. 等待 ACK
	ack, err := netx.ReadString(cfg.SessionConn, '\n', 1024)
	if err != nil {
		return fmt.Errorf("failed to receive ack: %v", err)
	}
	ack = strings.TrimSpace(ack)
	if !strings.HasPrefix(ack, "OK") {
		return fmt.Errorf("remote link failed: %s", ack)
	}
	cfg.Logger.Printf("[link] Remote ready (%s).", ack)

	// 解析 ACK 中的 caps（兼容老版本 R：没有 caps 字段即视为空集合）
	caps := parseAckCaps(ack)

	// 任一侧配置了 pp=v2，对端必须支持 pp_v2 能力位，否则握手失败
	if (lParams.Get("pp") == "v2" || rParams.Get("pp") == "v2") && !caps["pp_v2"] {
		return fmt.Errorf("remote does not support pp_v2 capability (ACK=%q). please upgrade the peer", ack)
	}

	cfg.SessionConn.SetDeadline(time.Time{})

	session, err := createMuxSession(cfg.Engine, cfg.KeepAliveTimeout, cfg.SessionConn, true)
	if err != nil {
		return err
	}

	remoteActive := !strings.HasPrefix(rConf, "none")
	// 作为 dialer，是否要从 stream 读 PROXY v2 头取决于"对端 listener 是否启用了 pp=v2"
	expectPP := rParams.Get("pp") == "v2"
	sessionDone := make(chan struct{})
	go func() {
		startRemoteStreamAcceptLoop(cfg, session, lParams.Get("outbound_bind"), !remoteActive, expectPP, nil)
		close(sessionDone)
	}()

	if lScheme != "none" {
		ln, err := prepareLocalListener(lHost, &cfg.LastListenAddress)
		if err != nil {
			return fmt.Errorf("local bind failed: %v", err)
		}

		rtConfig, err := setupLinkRuntimeConfig(cfg, lScheme, lParams, ln)
		if err != nil {
			ln.Close()
			return fmt.Errorf("local config setup failed: %v", err)
		}

		cfg.Logger.Printf("[link] Local service started.")
		return runLinkListener(cfg, session, ln, lScheme, rtConfig, sessionDone)
	}

	<-sessionDone
	return nil
}

// handleLinkMode 处理 link 形态（L 端）：验证对端 hello 为 linkagent 后
// 进入 L;R 握手流程。
func handleLinkMode(cfg *MuxSessionConfig) error {
	cfg.Logger.Println("Waiting for linkagent handshake...")
	cfg.SessionConn.SetDeadline(time.Now().Add(60 * time.Second))

	// 1. 读取 Hello
	hello := make([]byte, 16)
	if _, err := io.ReadFull(cfg.SessionConn, hello); err != nil {
		return fmt.Errorf("link read hello failed: %v", err)
	}
	peerModeStr := string(bytes.TrimRight(hello, "\x00"))

	if peerModeStr != "linkagent" {
		return fmt.Errorf("protocol mismatch: expected 'linkagent', got '%s'", peerModeStr)
	}

	// 2. 复用握手和运行逻辑
	return runLinkSessionWithHandshake(cfg, cfg.LinkLocalConf, cfg.LinkRemoteConf)
}

// handleListenMode 处理 listen 形态（-l 监听）。
// 自动探测 peer 类型：linkagent 则升级为 link 流程（虚拟 L=s5://port、
// R=none 配置），legacy socks5 则走无配置握手的旧流程。
func handleListenMode(cfg *MuxSessionConfig, notifyAddrChan chan<- string, done context.CancelFunc) error {
	if done != nil {
		defer done()
	}
	cfg.Logger.Println("Waiting for :mux handshake...")
	cfg.SessionConn.SetDeadline(time.Now().Add(60 * time.Second))

	hello := make([]byte, 16)
	if _, err := io.ReadFull(cfg.SessionConn, hello); err != nil {
		return fmt.Errorf("mux read hello failed: %v", err)
	}
	peerModeStr := string(bytes.TrimRight(hello, "\x00"))

	// ============================================
	// 分支 A: Peer 是 LinkAgent -> 复用 Link 流程
	// ============================================
	if peerModeStr == "linkagent" {
		// 构造虚拟配置：
		// L = s5://port（本地 SOCKS5 监听），R = none
		lConf := ""
		if !strings.Contains(cfg.Port, ":") {
			lConf = fmt.Sprintf("s5://0.0.0.0:%s", cfg.Port)
		} else {
			// 标准地址，用户 -l :8080 实际上就是 s5://:8080
			lConf = fmt.Sprintf("s5://%s", cfg.Port)
		}
		rConf := "none"

		cfg.Logger.Printf("[listen] Detected linkagent peer. Upgrading to link mode (L=%s, R=%s)", lConf, rConf)

		return runLinkSessionWithHandshake(cfg, lConf, rConf)
	}

	// ============================================
	// 分支 B: Peer 是 Legacy (Socks5/Other) -> 走旧流程 (无配置握手)
	// ============================================
	cfg.SessionConn.SetDeadline(time.Time{})

	session, err := createMuxSession(cfg.Engine, cfg.KeepAliveTimeout, cfg.SessionConn, true)
	if err != nil {
		return err
	}

	// 单向模式：drainOnly = true；legacy 流程不支持 pp=v2
	sessionDone := make(chan struct{})
	go func() {
		startRemoteStreamAcceptLoop(cfg, session, "", true, false, nil)
		close(sessionDone)
	}()

	params := make(url.Values)

	if !strings.HasPrefix(peerModeStr, "socks5") {
		return fmt.Errorf("unsupported peer mode: %s", peerModeStr)
	}
	scheme := "s5"

	ln, err := prepareLocalListener(cfg.Port, &cfg.LastListenAddress)
	if err != nil {
		return fmt.Errorf("local listen failed: %v", err)
	}

	if notifyAddrChan != nil {
		notifyAddrChan <- ln.Addr().String()
	}

	// 关键改动：调用 setupLinkRuntimeConfig
	rtConfig, err := setupLinkRuntimeConfig(cfg, scheme, params, ln)
	if err != nil {
		ln.Close()
		return fmt.Errorf("legacy setup failed: %v", err)
	}

	cfg.Logger.Printf("[listen] Service started (Legacy). PeerMode=%s", peerModeStr)
	return runLinkListener(cfg, session, ln, scheme, rtConfig, sessionDone)
}

// handleLinkAgentMode 处理 linkagent 形态（R 端常驻端）：发送 hello →
// 读取对端 R 配置 → 端口抢占裁决（Legacy 持有不可踢；指纹匹配才可踢，
// 见 GlobalPortRegistry）→ 绑定端口并登记 → 回 ACK（含 caps）→
// 建立 mux 会话并进入 accept/监听双循环。
func handleLinkAgentMode(cfg *MuxSessionConfig) error {
	if err := sendHello(cfg.SessionConn, "linkagent"); err != nil {
		return err
	}

	cfg.SessionConn.SetReadDeadline(time.Now().Add(25 * time.Second))
	reqStr, err := netx.ReadString(cfg.SessionConn, '\n', 1024)
	if err != nil {
		return fmt.Errorf("read config error: %w", err)
	}
	cfg.SessionConn.SetReadDeadline(time.Time{})

	reqStr = strings.TrimSpace(reqStr)
	rConf := reqStr
	peerActive := strings.Contains(rConf, "peer_active=1")

	rScheme, rHost, rParams, err := parseLinkConfig(rConf)
	if err != nil {
		cfg.SessionConn.Write([]byte(fmt.Sprintf("ERROR: %v\n", err)))
		return err
	}

	var ln net.Listener
	var rtConfig *linkRuntimeConfig
	var ackMsg string

	if rScheme != "none" {
		// -------------------------------------------------------------
		// [STEP 2] 严格的端口抢占安全检查
		// -------------------------------------------------------------
		ownerID := rParams.Get("owner") // 新请求带来的指纹

		bindKey := rHost
		if !strings.Contains(bindKey, ":") {
			bindKey = ":" + bindKey
		}

		if val, loaded := GlobalPortRegistry.Load(bindKey); loaded {
			oldOwner := val.(*PortOwner)

			// 默认拒绝
			canPreempt := false

			if oldOwner.OwnerID == "" {
				// 情况 A: 旧连接是 Legacy 版 (没有指纹)
				// 逻辑: "旧版无法被踢"。即便是新版也不允许踢旧版。
				// 必须等旧版自己断开。
				cfg.Logger.Printf("[mux] Port %s is held by Legacy client. Preemption DENIED.", bindKey)
				canPreempt = false
			} else {
				// 情况 B: 旧连接是 New 版 (有指纹)
				// 逻辑: "新版有owner，按照认证匹配才能踢"
				// 必须两个指纹都存在且相等
				if ownerID != "" && ownerID == oldOwner.OwnerID {
					cfg.Logger.Printf("[mux] Port %s owner match (%s). Allowing preemption.", bindKey, ownerID)
					canPreempt = true
				} else {
					// 指纹不匹配，或者新请求没带指纹
					cfg.Logger.Printf("[mux] Port %s locked by %s. Rejecting %s.", bindKey, oldOwner.OwnerID, ownerID)
					canPreempt = false
				}
			}

			if !canPreempt {
				errMsg := fmt.Sprintf("ERROR: Port %s is locked. Preemption denied.\n", bindKey)
				cfg.SessionConn.Write([]byte(errMsg))
				return fmt.Errorf("port conflict: permission denied")
			}

			// 验证通过，执行踢人
			cfg.Logger.Printf("[mux] Preempting port %s...", bindKey)
			if oldOwner.Listener != nil {
				oldOwner.Listener.Close() // 这会强制旧 Session 退出
			}
			GlobalPortRegistry.Delete(bindKey)
			time.Sleep(1 * time.Second)
		}
		// -------------------------------------------------------------

		// 3.1 绑定端口
		ln, err = prepareLocalListener(rHost, &cfg.LastListenAddress)
		if err != nil {
			cfg.SessionConn.Write([]byte(fmt.Sprintf("ERROR: bind failed: %v\n", err)))
			return err
		}

		// 3.2 配置分析
		rtConfig, err = setupLinkRuntimeConfig(cfg, rScheme, rParams, ln)
		if err != nil {
			ln.Close()
			errMsg := fmt.Sprintf("ERROR: config setup failed: %v\n", err)
			cfg.SessionConn.Write([]byte(errMsg))
			return err
		}

		// 3.3 注册当前客户端
		actualAddr := ln.Addr().String()
		newOwnerEntry := &PortOwner{
			OwnerID:  ownerID,
			Listener: ln,
		}
		GlobalPortRegistry.Store(bindKey, newOwnerEntry)

		// 退出时清理 Map (防止僵尸条目)
		// 只有当 Map 里的还是我自己时才删
		defer func() {
			if v, ok := GlobalPortRegistry.Load(bindKey); ok {
				if v.(*PortOwner) == newOwnerEntry {
					GlobalPortRegistry.Delete(bindKey)
				}
			}
		}()

		ackMsg = fmt.Sprintf("OK:%s;%s", actualAddr, buildAckCaps())
	} else {
		ackMsg = "OK:none;" + buildAckCaps()
	}

	session, err := createMuxSession(cfg.Engine, cfg.KeepAliveTimeout, cfg.SessionConn, false)
	if err != nil {
		if ln != nil {
			ln.Close()
		}
		cfg.SessionConn.Write([]byte(fmt.Sprintf("ERROR: createMuxSession failed: %v\n", err)))
		return err
	}

	if _, err := cfg.SessionConn.Write([]byte(ackMsg + "\n")); err != nil {
		if ln != nil {
			ln.Close()
		}
		return err
	}

	cfg.Logger.Printf("[linkagent] Session established. OwnerID=%s", rParams.Get("owner"))

	// 作为 dialer，是否要从 stream 读 PROXY v2 头取决于对端（L）listener 是否启用 pp=v2，
	// 这个信息由 L 通过 rConf 中的 peer_pp=v2 字段传过来。
	expectPP := rParams.Get("peer_pp") == "v2"
	sessionDone := make(chan struct{})
	go func() {
		startRemoteStreamAcceptLoop(cfg, session, rParams.Get("outbound_bind"), !peerActive, expectPP, cfg.LinkAgentUpstreamConfig)
		close(sessionDone)
	}()

	if rScheme != "none" && ln != nil {
		return runLinkListener(cfg, session, ln, rScheme, rtConfig, sessionDone)
	}

	<-sessionDone
	return nil
}

// -----------------------------------------------------------------------------
// Legacy & Common Handlers
// -----------------------------------------------------------------------------

// startRemoteStreamAcceptLoop 是对端流的接受循环：每条到达的流按隧道内
// SOCKS5 客户端处理（可选消费 PROXY v2 头、经上游代发）。
// expectProxyHeader：握手期协商出"对端是 listener 且开启了 pp=v2"则为 true，
// 此时每条 stream 在 OK 之后会先收到一个完整的 PROXY v2 头部，本侧需消费并透传到 target。
// drainOnly 置位时只排空流不服务（单向形态）。
func startRemoteStreamAcceptLoop(cfg *MuxSessionConfig, session interface{}, localbind string, drainOnly bool, expectProxyHeader bool, upstreamConfig *ProxyClientConfig) error {
	listener := newMuxListener(session)
	s5config := Socks5uConfig{
		Logger:               cfg.Logger,
		AccessCtrl:           cfg.AccessCtrl,
		ExpectProxyHeader:    expectProxyHeader,
		TunnelUpstreamConfig: upstreamConfig,
		DNSForwardAddr:       cfg.LinkAgentDNSForward,
	}
	if localbind != "" {
		s5config.Localbind = strings.Split(localbind, ",")
	}
	for {
		stream, err := listener.Accept()
		if err != nil {
			if isExpectedMuxClose(err) {
				return nil
			}
			return err
		}

		if drainOnly {
			stream.Close()
			continue
		}

		go handleSocks5ClientOnStream(&s5config, stream)
	}
}

// prepareLocalListener 负责绑定本地端口
func prepareLocalListener(listenAddrConf string, lastAddr *string) (net.Listener, error) {
	network := "tcp"
	laddr := listenAddrConf

	if laddr == "0" && lastAddr != nil && *lastAddr != "" {
		laddr = *lastAddr
	}

	noColons := false
	host, port, err := net.SplitHostPort(laddr)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") {
			if !strings.Contains(laddr, ":") {
				noColons = true
				laddr = ":" + laddr
				host, port, err = net.SplitHostPort(laddr)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("invalid listen address '%s': %v", laddr, err)
		}
	}

	if host == "" && noColons {
		host = "127.0.0.1"
	}

	laddr = net.JoinHostPort(host, port)

	if strings.HasPrefix(laddr, "0.0.0.0") {
		network = "tcp4"
	}

	ln, err := net.Listen(network, laddr)
	if err != nil {
		return nil, err
	}

	if (port == "0" || listenAddrConf == "0") && lastAddr != nil {
		*lastAddr = ln.Addr().String()
	}

	return ln, nil
}

// handleSocks5uMode 处理隧道内 SOCKS5 服务端形态：hello 后建立 mux
// 会话，接受全部到达流并服务。
func handleSocks5uMode(cfg *MuxSessionConfig) error {
	if err := sendHello(cfg.SessionConn, cfg.AppMode); err != nil {
		return err
	}

	session, err := createMuxSession(cfg.Engine, cfg.KeepAliveTimeout, cfg.SessionConn, false)
	if err != nil {
		return fmt.Errorf("create mux session failed: %v", err)
	}

	cfg.Logger.Printf("[socks5] tunnel server ready on mux session(%s).", cfg.SessionConn.RemoteAddr().String())
	err = startRemoteStreamAcceptLoop(cfg, session, "", false, false, nil)
	cfg.Logger.Printf("[socks5] finished(%s).", cfg.SessionConn.RemoteAddr().String())
	return err
}

// supportedCaps 本进程对外宣告的能力位（写进 R 端的 ACK）。新增能力时追加到这里即可。
var supportedCaps = []string{"pp_v2"}

// buildAckCaps 返回形如 "caps=pp_v2,xxx" 的片段。
func buildAckCaps() string {
	return "caps=" + strings.Join(supportedCaps, ",")
}

// parseAckCaps 从 ACK 中解析 caps。ACK 形如 "OK:<addr>;caps=pp_v2,xxx"。
// 老版本 ACK 没有 caps 段，返回空集合。
func parseAckCaps(ack string) map[string]bool {
	out := make(map[string]bool)
	for _, seg := range strings.Split(ack, ";") {
		seg = strings.TrimSpace(seg)
		if !strings.HasPrefix(seg, "caps=") {
			continue
		}
		for _, c := range strings.Split(seg[len("caps="):], ",") {
			c = strings.TrimSpace(c)
			if c != "" {
				out[c] = true
			}
		}
	}
	return out
}

// sendHello 发送 16 字节 NUL 填充的模式标识（会话形态协商）。
func sendHello(conn net.Conn, mode string) error {
	hello := make([]byte, 16)
	copy(hello, mode)
	_, err := conn.Write(hello)
	return err
}

// createMuxSession 按引擎名在连接上建立 mux 会话（keepAliveTimeout 为 0
// 时关闭 keep-alive）。
func createMuxSession(engine string, keepAliveTimeout int, conn net.Conn, isClient bool) (interface{}, error) {
	switch engine {
	case "yamux":
		muxConfig := yamux.DefaultConfig()
		if keepAliveTimeout == 0 {
			muxConfig.EnableKeepAlive = false
		} else {
			muxConfig.EnableKeepAlive = true
			muxConfig.KeepAliveInterval = time.Duration(keepAliveTimeout) * time.Second
		}
		if isClient {
			return yamux.Client(conn, muxConfig)
		}
		return yamux.Server(conn, muxConfig)
	case "smux":
		muxConfig := smux.DefaultConfig()
		if keepAliveTimeout == 0 {
			muxConfig.KeepAliveDisabled = true
		} else {
			muxConfig.KeepAliveDisabled = false
			if keepAliveTimeout < 30 {
				muxConfig.KeepAliveInterval = time.Duration(keepAliveTimeout/2) * time.Second
			} else {
				muxConfig.KeepAliveInterval = time.Duration(15) * time.Second
			}
			muxConfig.KeepAliveTimeout = time.Duration(keepAliveTimeout) * time.Second
		}
		if isClient {
			return smux.Client(conn, muxConfig)
		}
		return smux.Server(conn, muxConfig)
	default:
		return nil, fmt.Errorf("unknown mux engine: %s", engine)
	}
}

// openMuxStream 在会话上打开一条新流。
func openMuxStream(session interface{}) (net.Conn, error) {
	switch s := session.(type) {
	case *yamux.Session:
		return s.Open()
	case *smux.Session:
		return s.OpenStream()
	default:
		return nil, fmt.Errorf("unknown session type")
	}
}

// muxSessionLocalAddr 取会话本地地址（引擎无关）。
func muxSessionLocalAddr(session interface{}) string {
	var addr net.Addr
	switch s := session.(type) {
	case *yamux.Session:
		addr = s.LocalAddr()
	case *smux.Session:
		addr = s.LocalAddr()
	default:
		return ""
	}
	if addr != nil {
		return addr.String()
	} else {
		return ""
	}
}

// muxSessionRemoteAddr 取会话对端地址（引擎无关）。
func muxSessionRemoteAddr(session interface{}) string {
	var addr net.Addr
	switch s := session.(type) {
	case *yamux.Session:
		addr = s.RemoteAddr()
	case *smux.Session:
		addr = s.RemoteAddr()
	default:
		return ""
	}
	if addr != nil {
		return addr.String()
	} else {
		return ""
	}
}

// GenerateNetworkFingerprint 生成纯网络特征指纹 (无 Hostname/Username)
func GenerateNetworkFingerprint(localAddr string) string {
	// 1. 获取出口网卡特征 (MAC 或 接口名)
	netIdentity := getOutboundInterfaceIdentity(localAddr)

	// 2. 生成 SHA256 哈希 (仅依赖网络身份)
	// 加一个固定的盐值 (Salt) 防止彩虹表，虽然这里没传密码，但好习惯
	raw := fmt.Sprintf("mux_salt_v1|%s", netIdentity)
	hash := sha256.Sum256([]byte(raw))

	// 返回前 16 位 Hex
	return fmt.Sprintf("%x", hash)[:16]
}

// getOutboundInterfaceIdentity 获取出口网卡的唯一标识 (MAC 或 Name+Index)
func getOutboundInterfaceIdentity(localAddr string) string {
	localIP, _, err := net.SplitHostPort(localAddr)
	if err != nil {
		return getFallbackIdentity("")
	}

	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip.String() == localIP {
				// 优先返回 MAC
				if len(iface.HardwareAddr) > 0 {
					return fmt.Sprintf("%s|%s|a", localIP, iface.HardwareAddr.String())
				}
				// VPN/Tun 接口无 MAC，返回 "Name"
				return fmt.Sprintf("%s|%s|b", localIP, iface.Name)
			}
		}
	}
	return getFallbackIdentity(localIP)
}

// getFallbackIdentity 兜底方案
func getFallbackIdentity(localIP string) string {
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 && len(i.HardwareAddr) > 0 {
			return fmt.Sprintf("%s|%s|c", localIP, i.HardwareAddr.String())
		}
	}
	if len(ifaces) > 0 {
		return fmt.Sprintf("%s|%s|d", localIP, ifaces[0].Name)
	}
	return fmt.Sprintf("%s||e", localIP)
}
