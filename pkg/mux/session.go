// Package mux 提供引擎无关的多路复用会话原语：在一条已建立的连接上
// 打开与接受多条并发流。上游是任意 net.Conn（通常是 secure 协商后的
// 加密连接或打洞产物）；下游是 Open/Accept 返回的 Stream（net.Conn）
// 与 Listener 适配器；不变量：smux/yamux 的语义差异（keep-alive 时序、
// 窗口与缓冲默认值）收口在 NewSession 一处，调用方只面对 Session、
// Stream、Listener 三个概念，L;R 握手等编排不进本包（ADR-0006）。
package mux

import (
	"fmt"
	"net"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/threatexpert/gonc/v4/pkg/netx"
	"github.com/xtaci/smux"
)

// 引擎名常量：Config.Engine 的取值。
const (
	// EngineSmux 是 smux 引擎（默认，ADR-0004）。
	EngineSmux = "smux"
	// EngineYamux 是 yamux 引擎（可作为可选替换）。
	EngineYamux = "yamux"
)

// DefaultEngine 是 Config.Engine 为空时的默认引擎（ADR-0004 定于 smux）。
const DefaultEngine = EngineSmux

// Config 是会话配置：引擎选择、角色与 keep-alive/窗口旋钮，零值即默认。
type Config struct {
	Engine           string // EngineSmux（空值默认）/ EngineYamux
	IsClient         bool   // dialer 侧为 true，同一连接的两端必须互补
	KeepAliveTimeout int    // keep-alive 超时秒数，0 表示关闭 keep-alive
	MaxReceiveBuffer uint32 // smux：会话级接收缓冲字节（0=默认 4MiB）
	MaxStreamBuffer  uint32 // smux：单流接收缓冲字节（0=默认 64KiB）
	StreamWindowSize uint32 // yamux：单流初始窗口字节（0=默认 256KiB）
	AcceptBacklog    int    // yamux：Accept 积压上限（0=默认 256）
}

// Session 是引擎无关的 mux 会话：Open 打开新流，Accept 接受对端打开的流。
type Session struct {
	yamuxSession *yamux.Session
	smuxSession  *smux.Session
}

// NewSession 按配置在 conn 上建立 mux 会话。keep-alive 语义与 v3 编排
// 实现逐项一致：超时为 0 关闭 keep-alive；smux 侧间隔取超时的一半
// （不足 30 秒时）或 15 秒（超时 ≥30 秒时），yamux 侧间隔等于超时。
func NewSession(conn net.Conn, cfg Config) (*Session, error) {
	engine := cfg.Engine
	if engine == "" {
		engine = DefaultEngine
	}
	switch engine {
	case EngineYamux:
		muxConfig := yamuxConfigFor(cfg)
		if cfg.IsClient {
			return wrapYamux(yamux.Client(conn, muxConfig))
		}
		return wrapYamux(yamux.Server(conn, muxConfig))
	case EngineSmux:
		muxConfig := smuxConfigFor(cfg)
		if cfg.IsClient {
			return wrapSmux(smux.Client(conn, muxConfig))
		}
		return wrapSmux(smux.Server(conn, muxConfig))
	default:
		return nil, fmt.Errorf("unknown mux engine: %s", cfg.Engine)
	}
}

// yamuxConfigFor 把统一 Config 映射为 yamux.Config（窗口/积压零值用默认）。
func yamuxConfigFor(cfg Config) *yamux.Config {
	muxConfig := yamux.DefaultConfig()
	if cfg.KeepAliveTimeout == 0 {
		muxConfig.EnableKeepAlive = false
	} else {
		muxConfig.EnableKeepAlive = true
		muxConfig.KeepAliveInterval = time.Duration(cfg.KeepAliveTimeout) * time.Second
	}
	if cfg.StreamWindowSize != 0 {
		muxConfig.MaxStreamWindowSize = cfg.StreamWindowSize
	}
	if cfg.AcceptBacklog != 0 {
		muxConfig.AcceptBacklog = cfg.AcceptBacklog
	}
	return muxConfig
}

// smuxConfigFor 把统一 Config 映射为 smux.Config（缓冲零值用默认）。
func smuxConfigFor(cfg Config) *smux.Config {
	muxConfig := smux.DefaultConfig()
	if cfg.KeepAliveTimeout == 0 {
		muxConfig.KeepAliveDisabled = true
	} else {
		muxConfig.KeepAliveDisabled = false
		if cfg.KeepAliveTimeout < 30 {
			muxConfig.KeepAliveInterval = time.Duration(cfg.KeepAliveTimeout/2) * time.Second
		} else {
			muxConfig.KeepAliveInterval = 15 * time.Second
		}
		muxConfig.KeepAliveTimeout = time.Duration(cfg.KeepAliveTimeout) * time.Second
	}
	if cfg.MaxReceiveBuffer != 0 {
		muxConfig.MaxReceiveBuffer = int(cfg.MaxReceiveBuffer)
	}
	if cfg.MaxStreamBuffer != 0 {
		muxConfig.MaxStreamBuffer = int(cfg.MaxStreamBuffer)
	}
	return muxConfig
}

// wrapYamux 包装 yamux 会话（构造失败时透传错误）。
func wrapYamux(s *yamux.Session, err error) (*Session, error) {
	if err != nil {
		return nil, err
	}
	return &Session{yamuxSession: s}, nil
}

// wrapSmux 包装 smux 会话（构造失败时透传错误）。
func wrapSmux(s *smux.Session, err error) (*Session, error) {
	if err != nil {
		return nil, err
	}
	return &Session{smuxSession: s}, nil
}

// Open 在会话上打开一条到对端的新流。
func (s *Session) Open() (*Stream, error) {
	var conn net.Conn
	var err error
	switch {
	case s.yamuxSession != nil:
		conn, err = s.yamuxSession.Open()
	case s.smuxSession != nil:
		conn, err = s.smuxSession.OpenStream()
	default:
		return nil, fmt.Errorf("mux session not initialized")
	}
	if err != nil {
		return nil, err
	}
	return newStream(conn, s.RemoteAddrString(), s.LocalAddrString()), nil
}

// Accept 接受对端打开的一条新流（无流时阻塞）。
func (s *Session) Accept() (*Stream, error) {
	var conn net.Conn
	var err error
	switch {
	case s.yamuxSession != nil:
		conn, err = s.yamuxSession.Accept()
	case s.smuxSession != nil:
		conn, err = s.smuxSession.AcceptStream()
	default:
		return nil, fmt.Errorf("mux session not initialized")
	}
	if err != nil {
		return nil, err
	}
	return newStream(conn, s.RemoteAddrString(), s.LocalAddrString()), nil
}

// Close 关闭整个会话及其全部流。
func (s *Session) Close() error {
	switch {
	case s.yamuxSession != nil:
		return s.yamuxSession.Close()
	case s.smuxSession != nil:
		return s.smuxSession.Close()
	default:
		return fmt.Errorf("mux session not initialized")
	}
}

// IsClosed 报告本端会话是否已整体关闭（引擎语义：对端关闭不经此标志，
// 需经 Open/Accept 返回的错误感知）。
func (s *Session) IsClosed() bool {
	switch {
	case s.yamuxSession != nil:
		return s.yamuxSession.IsClosed()
	case s.smuxSession != nil:
		return s.smuxSession.IsClosed()
	default:
		return true
	}
}

// NumStreams 返回当前活跃流数（观测用）。
func (s *Session) NumStreams() int {
	switch {
	case s.yamuxSession != nil:
		return s.yamuxSession.NumStreams()
	case s.smuxSession != nil:
		return s.smuxSession.NumStreams()
	default:
		return 0
	}
}

// LocalAddr 返回会话本地占位地址（mux 流无网络语义，仅供日志展示）。
func (s *Session) LocalAddr() net.Addr {
	return netx.DummyAddr(s.LocalAddrString())
}

// RemoteAddr 返回会话对端占位地址。
func (s *Session) RemoteAddr() net.Addr {
	return netx.DummyAddr(s.RemoteAddrString())
}

// LocalAddrString 取会话底层连接的本地地址字符串（取不到为空串）。
func (s *Session) LocalAddrString() string {
	var addr net.Addr
	switch {
	case s.yamuxSession != nil:
		addr = s.yamuxSession.LocalAddr()
	case s.smuxSession != nil:
		addr = s.smuxSession.LocalAddr()
	}
	if addr != nil {
		return addr.String()
	}
	return ""
}

// RemoteAddrString 取会话底层连接的对端地址字符串（取不到为空串）。
func (s *Session) RemoteAddrString() string {
	var addr net.Addr
	switch {
	case s.yamuxSession != nil:
		addr = s.yamuxSession.RemoteAddr()
	case s.smuxSession != nil:
		addr = s.smuxSession.RemoteAddr()
	}
	if addr != nil {
		return addr.String()
	}
	return ""
}

// Stream 是带可读本地/远端占位地址的 mux 流，实现 net.Conn。
type Stream struct {
	net.Conn
	laddr string
	raddr string
}

// newStream 构造流包装（空地址以 local/remote 兜底）。
func newStream(conn net.Conn, remoteAddr, localAddr string) *Stream {
	if remoteAddr == "" {
		remoteAddr = "remote"
	}
	if localAddr == "" {
		localAddr = "local"
	}
	return &Stream{
		Conn:  conn,
		raddr: remoteAddr,
		laddr: localAddr,
	}
}

// CloseWrite 结束本端写入。v3 语义：smux 流不支持半关闭，此处对两种
// 引擎统一为整流关闭（调用方以读超时窗口完成排空）。
func (s *Stream) CloseWrite() error {
	return s.Conn.Close()
}

// LocalAddr 返回流的本地占位地址。
func (s *Stream) LocalAddr() net.Addr {
	return netx.DummyAddr(s.laddr)
}

// RemoteAddr 返回流的对端占位地址。
func (s *Stream) RemoteAddr() net.Addr {
	return netx.DummyAddr(s.raddr)
}
