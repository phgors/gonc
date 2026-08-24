package apps

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
	"github.com/xtaci/smux"
)

// DefaultVarMuxKeepAliveTimeout 是 mux 会话 keep-alive 超时的默认秒数。
const DefaultVarMuxKeepAliveTimeout = 30

// AppMuxConfig 是 :mux（多路复用应用）的运行配置，AppMode 决定形态：
// link（链路隧道）/ linkagent（链路隧道常驻端）。多路复用引擎定于
// smux（ADR-0004）。
type AppMuxConfig struct {
	Logger           *log.Logger
	AppMode          string // link / linkagent
	LinkLocalConf    string // link 形态的 L 配置（本端 s5:// 监听）
	LinkRemoteConf   string // link 形态的 R 配置（对端监听，none 表示不开）
	AccessCtrl       *acl.ACL
	KeepAliveTimeout int
}

// MuxSessionConfig 是单条连接上的 :mux 会话：应用配置 + 该连接。
type MuxSessionConfig struct {
	AppMuxConfig
	SessionConn net.Conn
	// lastListenAddress 是本会话内端口 0 随机端口的记忆：同一条 mux 会话
	// 期间多次（重）绑定时复用首次分配的端口。随会话生灭、不跨连接——
	// 历史上放在 AppMuxConfig 曾暗示跨连接记忆，但按值嵌入从未跨连接
	// 生效也无人消费，如实下沉到会话层。
	lastListenAddress string
}

// chanError 是 streamCopy 回传的错误及其方向编号。
type chanError struct {
	id  int
	err error
}

// muxListener 把 mux 会话适配为 net.Listener：Accept 取对端打开的新流。
type muxListener struct {
	session *smux.Session
	raddr   string
	laddr   string
}

// newMuxListener 构造 mux 会话的 listener 适配。
func newMuxListener(session *smux.Session) *muxListener {
	return &muxListener{
		session: session,
		raddr:   session.RemoteAddr().String(),
		laddr:   session.LocalAddr().String(),
	}
}

func (m *muxListener) Accept() (net.Conn, error) {
	stream, err := m.session.AcceptStream()
	if err != nil {
		return nil, err
	}

	return newStreamWrapper(stream, m.raddr, m.laddr), nil
}

func (m *muxListener) Close() error {
	return m.session.Close()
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

// streamCopy 单向拷贝：结束后对支持半关闭的一端收尾，并回传方向编号与错误。
func streamCopy(dst io.WriteCloser, src io.Reader, errCh chan<- chanError, id int) {
	type closeWriter interface {
		CloseWrite() error
	}
	_, err := io.Copy(dst, src)
	if tcpConn, ok := dst.(closeWriter); ok {
		tcpConn.CloseWrite()
	}
	errCh <- chanError{id: id, err: err}
}

// bidirectionalCopy 双向桥接：任一方向结束即给另一方向 30 秒收尾窗口
// （半关闭语义下常能无感排空），随后整体结束。
func bidirectionalCopy(local io.ReadWriteCloser, stream io.ReadWriteCloser) {
	errCh := make(chan chanError, 2)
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

// spawnMuxApp 是 :mux 的连接分发入口：替身 IO 上启动多路复用应用
// （linkagent/link 形态的预初始化与 L;R 配置解析归 NewP2PConfig
// 结构化所有，配置经 runAppConfig 传入）。
func spawnMuxApp(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats) {
	muxAppMainWithConfig(pipeConn, ncconfig.runAppConfig.(*AppMuxConfig))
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
func newMuxLinkAgentConfig(logWriter io.Writer) *AppMuxConfig {
	config := newMuxAppConfig(logWriter)
	config.AppMode = "linkagent"
	return config
}

// newMuxAppConfig 构造 keep-alive 为默认值的 :mux 配置基底。
func newMuxAppConfig(logWriter io.Writer) *AppMuxConfig {
	return &AppMuxConfig{
		Logger:           termout.NewLog(logWriter, "[:mux] "),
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

	_, err := parseLinkConfig(conf) //校验
	if err != nil {
		return "", err
	}

	// 不是纯端口，原样返回
	return conf, nil
}

// muxAppMainWithConfig 是 :mux 应用主体：按 AppMode 分发会话处理。
func muxAppMainWithConfig(conn net.Conn, config *AppMuxConfig) {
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

// handleMuxSession 按形态分派：link / linkagent。
func handleMuxSession(cfg *MuxSessionConfig) error {
	switch cfg.AppMode {
	case "link":
		return handleLinkMode(cfg)
	case "linkagent":
		return handleLinkAgentMode(cfg)
	default:
		return fmt.Errorf("unsupported app mode: %s", cfg.AppMode)
	}
}

// -----------------------------------------------------------------------------
// Link Logic Implementation
// -----------------------------------------------------------------------------

// linkConfig 是解析后的单条 Link 配置（L 或 R）：scheme、监听主机、查询
// 参数，以及从 URL userinfo/scheme 修饰词解析出的鉴权与 TLS 形态——
// 历史上 _user/_password/_tls 以暗道参数混进查询集再由下游读回，
// 现显式化为具名字段（查询集只承载真正的线上参数）。
type linkConfig struct {
	Scheme string
	Host   string
	Params url.Values
	User   string
	Pass   string
	UseTLS bool
}

// parseLinkConfig 解析单个 Link 配置 (L 或 R)
// 修改说明: 确保 Params 始终不为 nil，支持 none?param=val 格式
func parseLinkConfig(conf string) (*linkConfig, error) {
	// 创建一个空的 Values，防止返回 nil 导致调用方 .Get() panic
	safeParams := make(url.Values)

	if conf == "none" {
		return &linkConfig{Scheme: "none", Params: safeParams}, nil
	}

	// 支持 "none?outbound_bind=x.x.x.x" 这种写法
	if strings.HasPrefix(conf, "none?") {
		parts := strings.SplitN(conf, "?", 2)
		if len(parts) == 2 {
			q, err := url.ParseQuery(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid none query: %v", err)
			}
			return &linkConfig{Scheme: "none", Params: q}, nil
		}
		// 只有 none? 但没有参数
		return &linkConfig{Scheme: "none", Params: safeParams}, nil
	}

	u, err := url.Parse(conf)
	if err != nil {
		return nil, err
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
				return nil, fmt.Errorf("unknown scheme modifier '+%s'", p)
			}
		}
	}

	// "s5" -> 本地 SOCKS5 监听
	// "none" -> no operation (but might carry params)
	if baseScheme != "s5" && baseScheme != "none" {
		return nil, fmt.Errorf("unknown scheme '%s', use s5://", baseScheme)
	}

	pass, _ := u.User.Password()
	return &linkConfig{
		Scheme: baseScheme,
		Host:   u.Host,
		Params: u.Query(),
		User:   u.User.Username(),
		Pass:   pass,
		UseTLS: useTLS,
	}, nil
}

// appendLinkParam 按查询串习语向 sendConf 追加一个握手参数——分隔规则
// 单源（首参 ?、后续 &；历史上写侧手工拼、读侧子串嗅探两习语分裂，
// 改一个参数要动两处两种写法）。
func appendLinkParam(sendConf *string, key, value string) {
	sep := "&"
	if !strings.Contains(*sendConf, "?") {
		sep = "?"
	}
	*sendConf += sep + key + "=" + value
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
func setupLinkRuntimeConfig(muxcfg *MuxSessionConfig, lc *linkConfig, ln net.Listener) (*linkRuntimeConfig, error) {
	cfg := &linkRuntimeConfig{}
	var err error
	var cert *tls.Certificate

	// 1. TLS 配置分析（scheme 修饰词解析的显式形态，历史上经 _tls 暗道参数读回）
	if lc.UseTLS {
		cfg.UseTLS = true
		cfg.NtConfig = secure.NewNegotiationConfig()
		cfg.NtConfig.Label = "[link-tls]"
		cfg.NtConfig.KeepAlive = 0
		intent := secure.NegotiationIntent{IsClient: false, UseTLS: true}
		if err := intent.ApplyTo(cfg.NtConfig); err != nil {
			return nil, fmt.Errorf("failed to derive TLS negotiation config: %v", err)
		}
		sslCertFile := lc.Params.Get("cert")
		sslKeyFile := lc.Params.Get("key")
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
	if pp := lc.Params.Get("pp"); pp != "" {
		if pp != "v2" {
			return nil, fmt.Errorf("invalid pp value '%s', only 'v2' is supported", pp)
		}
		cfg.ProxyProto = pp
	}

	// 2. Scheme 特定配置分析（鉴权来自 URL userinfo 的显式形态，历史上经
	// _user/_password 暗道参数读回）
	switch lc.Scheme {
	case "s5":
		cfg.Username = lc.User
		cfg.Password = lc.Pass
		muxcfg.Logger.Printf("[link-s5] Listening on %s\n", ln.Addr().String())
	}

	return cfg, nil
}

// runLinkListener 核心运行循环
// 注意：现在它接收预处理好的 *linkRuntimeConfig，不再进行配置解析
func runLinkListener(muxcfg *MuxSessionConfig, session *smux.Session, ln net.Listener, scheme string, rtConfig *linkRuntimeConfig, doneChan <-chan struct{}) error {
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
			nconn, err := secure.DoNegotiationContext(context.Background(), rtConfig.NtConfig, c, nil)
			if err != nil {
				muxcfg.Logger.Println("[link-s5] TLS negotiation failed:", err)
				c.Close()
				return
			}
			copy(keyingMaterial[:], nconn.KeyingMaterial[:])
			c = nconn
		}

		defer c.Close()

		stream, err := session.OpenStream()
		if err != nil {
			if !isExpectedMuxClose(err) {
				muxcfg.Logger.Println("mux Open failed:", err)
			}
			return
		}
		streamWithCloseWrite := newStreamWrapper(stream, session.RemoteAddr().String(), session.LocalAddr().String())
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
	lc, err := parseLinkConfig(lConf)
	if err != nil {
		return fmt.Errorf("local config parse error: %v", err)
	}
	// 同时解析 R-Config（用来知道对端 listener 是否启用 pp=v2）
	rc, err := parseLinkConfig(rConf)
	if err != nil {
		return fmt.Errorf("remote config parse error: %v", err)
	}

	localActive := "0"
	if lc.Scheme != "none" {
		localActive = "1"
	}

	sendConf := rConf
	appendLinkParam(&sendConf, "peer_active", localActive)

	// 若本端（L）开了 pp=v2，需告知对端"我会发 PROXY v2 头"，对端作为 dialer 才会读
	if lc.Params.Get("pp") == "v2" {
		appendLinkParam(&sendConf, "peer_pp", "v2")
	}

	if !strings.HasPrefix(rConf, "none") {
		// 追加 owner 参数
		fingerprint := generateNetworkFingerprint(cfg.SessionConn.LocalAddr().String())
		appendLinkParam(&sendConf, "owner", fingerprint)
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
	if (lc.Params.Get("pp") == "v2" || rc.Params.Get("pp") == "v2") && !caps["pp_v2"] {
		return fmt.Errorf("remote does not support pp_v2 capability (ACK=%q). please upgrade the peer", ack)
	}

	cfg.SessionConn.SetDeadline(time.Time{})

	session, err := createMuxSession(cfg.KeepAliveTimeout, cfg.SessionConn, true)
	if err != nil {
		return err
	}

	remoteActive := !strings.HasPrefix(rConf, "none")
	// 作为 dialer，是否要从 stream 读 PROXY v2 头取决于"对端 listener 是否启用了 pp=v2"
	expectPP := rc.Params.Get("pp") == "v2"
	sessionDone := make(chan struct{})
	go func() {
		startRemoteStreamAcceptLoop(cfg, session, lc.Params.Get("outbound_bind"), !remoteActive, expectPP)
		close(sessionDone)
	}()

	if lc.Scheme != "none" {
		ln, err := prepareLocalListener(lc.Host, &cfg.lastListenAddress)
		if err != nil {
			return fmt.Errorf("local bind failed: %v", err)
		}

		rtConfig, err := setupLinkRuntimeConfig(cfg, lc, ln)
		if err != nil {
			ln.Close()
			return fmt.Errorf("local config setup failed: %v", err)
		}

		cfg.Logger.Printf("[link] Local service started.")
		return runLinkListener(cfg, session, ln, lc.Scheme, rtConfig, sessionDone)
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
	rLink, err := parseLinkConfig(rConf)
	if err != nil {
		cfg.SessionConn.Write([]byte(fmt.Sprintf("ERROR: %v\n", err)))
		return err
	}
	rScheme, rHost, rParams := rLink.Scheme, rLink.Host, rLink.Params
	// peer_active 经查询习语读取（历史上子串嗅探与相邻参数的 query 习语分裂）
	peerActive := rParams.Get("peer_active") == "1"

	var ln net.Listener
	var rtConfig *linkRuntimeConfig
	var ackMsg string

	if rScheme != "none" {
		// -------------------------------------------------------------
		// [STEP 2] 端口仲裁：Legacy 持有不可踢、指纹匹配才允许抢占
		// （规则与指纹生成收在 portarbiter.go，处理器只问仲裁）
		// -------------------------------------------------------------
		ownerID := rParams.Get("owner") // 新请求带来的指纹

		acquiredLn, releasePort, acquireErr := portRegistry.Acquire(rHost, ownerID, func() (net.Listener, error) {
			return prepareLocalListener(rHost, &cfg.lastListenAddress)
		}, cfg.Logger)
		if acquireErr != nil {
			if errors.Is(acquireErr, errPortPreemptDenied) {
				errMsg := fmt.Sprintf("ERROR: Port %s is locked. Preemption denied.\n", normalizeBindKey(rHost))
				cfg.SessionConn.Write([]byte(errMsg))
				return fmt.Errorf("port conflict: permission denied")
			}
			cfg.SessionConn.Write([]byte(fmt.Sprintf("ERROR: bind failed: %v\n", acquireErr)))
			return acquireErr
		}
		defer releasePort()
		ln = acquiredLn

		// 3.2 配置分析
		rtConfig, err = setupLinkRuntimeConfig(cfg, rLink, ln)
		if err != nil {
			ln.Close()
			errMsg := fmt.Sprintf("ERROR: config setup failed: %v\n", err)
			cfg.SessionConn.Write([]byte(errMsg))
			return err
		}

		actualAddr := ln.Addr().String()
		ackMsg = fmt.Sprintf("OK:%s;%s", actualAddr, buildAckCaps())
	} else {
		ackMsg = "OK:none;" + buildAckCaps()
	}

	session, err := createMuxSession(cfg.KeepAliveTimeout, cfg.SessionConn, false)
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
		startRemoteStreamAcceptLoop(cfg, session, rParams.Get("outbound_bind"), !peerActive, expectPP)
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
// SOCKS5 客户端处理（可选消费 PROXY v2 头）。
// expectProxyHeader：握手期协商出"对端是 listener 且开启了 pp=v2"则为 true，
// 此时每条 stream 在 OK 之后会先收到一个完整的 PROXY v2 头部，本侧需消费并透传到 target。
// drainOnly 置位时只排空流不服务（单向形态）。
func startRemoteStreamAcceptLoop(cfg *MuxSessionConfig, session *smux.Session, localbind string, drainOnly bool, expectProxyHeader bool) error {
	listener := newMuxListener(session)
	s5config := Socks5uConfig{
		Logger:            cfg.Logger,
		AccessCtrl:        cfg.AccessCtrl,
		ExpectProxyHeader: expectProxyHeader,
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

// createMuxSession 在连接上建立 smux 会话（keepAliveTimeout 为 0 时关闭
// keep-alive）。
func createMuxSession(keepAliveTimeout int, conn net.Conn, isClient bool) (*smux.Session, error) {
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
}
