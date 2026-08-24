package apps

// 链路隧道（:mux link s5://...;none ↔ :mux linkagent）内 SOCKS5 的端到端特征化测试。
// 两侧 mux 会话运行在同一对 net.Pipe 上，入口监听与目标 echo 均为回环地址，
// 不依赖真实网络/真实代理/真实 broker。

import (
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// reserveLoopbackPort 预占一个回环端口并释放，供随后的链路配置使用。
func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// startLinkTunnelOverPipe 在内存管道两侧启动 :mux link（本地 SOCKS5 入口）与
// :mux linkagent（对端出口），返回入口监听地址。tuneAgent 可调整出口侧配置
// （如上游代理、DNS 转发地址）。
func startLinkTunnelOverPipe(t *testing.T, lConf string, tuneAgent func(*AppMuxConfig)) string {
	t.Helper()
	return startLinkTunnelOverPipeEx(t, lConf, "none", tuneAgent, nil)
}

// startLinkTunnelOverPipeEx 是 rConf 可参数化的扩展形态：rConf 非 none 时
// 出口侧（agent）按 R 配置开监听、入口侧（link）作为流服务端（反向隧道）；
// wrapAgent 可包装 agent 侧连接（如捕获会话结束信号）。
func startLinkTunnelOverPipeEx(t *testing.T, lConf, rConf string, tuneAgent func(*AppMuxConfig), wrapAgent func(net.Conn) net.Conn) string {
	t.Helper()
	port := reserveLoopbackPort(t)
	entryAddr := fmt.Sprintf("127.0.0.1:%d", port)

	entryConn, agentConn := net.Pipe()
	t.Cleanup(func() {
		entryConn.Close()
		agentConn.Close()
	})

	agentCfg := &AppMuxConfig{
		AppMode: "linkagent",
		Logger:  log.New(io.Discard, "", 0),
	}
	if tuneAgent != nil {
		tuneAgent(agentCfg)
	}
	if wrapAgent != nil {
		agentConn = wrapAgent(agentConn)
	}
	go muxAppMainWithConfig(agentConn, agentCfg)

	// 仅含格式动词的 lConf 才做端口代入——对 "none" 直接 Sprintf 会产出
	// "none%!(EXTRA int=…)"（fmt 对无动词格式串也追加 EXTRA 标记）
	lConfValue := lConf
	if strings.Contains(lConf, "%") {
		lConfValue = fmt.Sprintf(lConf, port)
	}
	linkCfg := &AppMuxConfig{
		AppMode:        "link",
		LinkLocalConf:  lConfValue,
		LinkRemoteConf: rConf,
		Logger:         log.New(io.Discard, "", 0),
	}
	go muxAppMainWithConfig(entryConn, linkCfg)

	if lConf != "none" { // 反向形态 L 无监听，入口探针跳过（就绪探针由 R 地址承担）
		awaitTCPReady(t, entryAddr)
	}
	return entryAddr
}

func awaitTCPReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("entry listener %s not ready: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMuxTunnel_Socks5ConnectRoundtrip(t *testing.T) {
	echoAddr := startTCPEcho(t)
	entryAddr := startLinkTunnelOverPipe(t, "s5://127.0.0.1:%d", nil)

	pc, err := NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout through tunnel: %v", err)
	}
	defer conn.Close()

	s5ReadWriteRoundtrip(t, conn, "tunnel-connect-roundtrip")
}

func TestMuxTunnel_Socks5Auth(t *testing.T) {
	echoAddr := startTCPEcho(t)

	t.Run("correct credentials", func(t *testing.T) {
		entryAddr := startLinkTunnelOverPipe(t, "s5://carol:s3cret@127.0.0.1:%d", nil)
		pc, err := NewProxyClient(s5ClientTestConfig(t, entryAddr, "carol", "s3cret"))
		if err != nil {
			t.Fatalf("NewProxyClient: %v", err)
		}
		conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("DialTimeout: %v", err)
		}
		defer conn.Close()

		s5ReadWriteRoundtrip(t, conn, "tunnel-authed")
	})

	t.Run("wrong credentials", func(t *testing.T) {
		entryAddr := startLinkTunnelOverPipe(t, "s5://carol:s3cret@127.0.0.1:%d", nil)
		pc, err := NewProxyClient(s5ClientTestConfig(t, entryAddr, "carol", "nope"))
		if err != nil {
			t.Fatalf("NewProxyClient: %v", err)
		}
		_, err = pc.DialTimeout("tcp", echoAddr, 10*time.Second)
		if err == nil {
			t.Fatal("DialTimeout succeeded with wrong credentials")
		}
	})
}

func TestMuxTunnel_ConnectFailurePropagatesToClient(t *testing.T) {
	closedPort := reserveLoopbackPort(t)
	entryAddr := startLinkTunnelOverPipe(t, "s5://127.0.0.1:%d", nil)

	pc, err := NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	_, err = pc.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", closedPort), 15*time.Second)
	if err == nil {
		t.Fatal("DialTimeout succeeded against a closed port")
	}
	if !strings.Contains(err.Error(), "SOCKS5") {
		t.Fatalf("error = %v, want SOCKS5 failure surfaced to client", err)
	}
}

func TestMuxTunnel_UDPAssociateRoundtrip(t *testing.T) {
	udpEcho := startUDPEcho(t)
	entryAddr := startLinkTunnelOverPipe(t, "s5://127.0.0.1:%d", nil)

	pc, err := NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	conn, err := pc.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpEcho.Port), 15*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout udp through tunnel: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(10 * time.Second))
	payload := []byte("tunnel-udp-payload")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("udp payload = %q, want %q", string(buf[:n]), string(payload))
	}
}

// TestMuxTunnel_ReversedTunnelRoundtrip 反向隧道：link 侧 L=none、R 指定
// s5 监听——出口侧（agent）经线上端口仲裁开监听，来访 SOCKS5 客户端的流
// 隧道回 link 侧出口（startRemoteStreamAcceptLoop 首次作为服务侧执行）。
func TestMuxTunnel_ReversedTunnelRoundtrip(t *testing.T) {
	echoAddr := startTCPEcho(t)
	rPort := reserveLoopbackPort(t)
	rAddr := fmt.Sprintf("127.0.0.1:%d", rPort)

	// L=none：helper 的 entryAddr 探测对反向形态无意义（L 无监听），
	// 直接以 R 地址为就绪探针。
	startLinkTunnelOverPipeEx(t, "none", fmt.Sprintf("s5://%s", rAddr), nil, nil)
	awaitTCPReady(t, rAddr)

	pc, err := NewProxyClient(s5ClientTestConfig(t, rAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout through reversed tunnel: %v", err)
	}
	defer conn.Close()

	s5ReadWriteRoundtrip(t, conn, "reversed-tunnel-roundtrip")
}

// notifyOnCloseConn 包装连接，在底层 Close 时发信号（观察会话终结）。
type notifyOnCloseConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *notifyOnCloseConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestMuxTunnel_WirePreemptionSameFingerprint 线上抢占：同进程两条 link
// 会话（指纹一致——同一出站接口身份）请求同一 R 端口，第二条必须踢掉
// 第一条（关闭旧监听强制旧会话退出）并接管端口——仲裁器存在的本意场景，
// 此前测试恒走 none 从未线上执行。
func TestMuxTunnel_WirePreemptionSameFingerprint(t *testing.T) {
	echoAddr := startTCPEcho(t)
	rPort := reserveLoopbackPort(t)
	rAddr := fmt.Sprintf("127.0.0.1:%d", rPort)
	rConf := fmt.Sprintf("s5://%s", rAddr)

	agent1Done := make(chan struct{})
	startLinkTunnelOverPipeEx(t, "none", rConf, nil, func(c net.Conn) net.Conn {
		return &notifyOnCloseConn{Conn: c, closed: agent1Done}
	})
	awaitTCPReady(t, rAddr)

	// 第一条会话先证明可服务
	pc, err := NewProxyClient(s5ClientTestConfig(t, rAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	conn1, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("first DialTimeout: %v", err)
	}
	s5ReadWriteRoundtrip(t, conn1, "preempt-before")

	// 第二条会话同 R：同指纹必须抢占（旧监听关闭→旧会话退出）
	startLinkTunnelOverPipeEx(t, "none", rConf, nil, nil)
	select {
	case <-agent1Done:
	case <-time.After(5 * time.Second):
		t.Fatal("第二条会话未抢占第一条（旧 agent 会话未退出）")
	}

	// 端口由新会话接管，照常服务
	awaitTCPReady(t, rAddr)
	conn2, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout after preemption: %v", err)
	}
	defer conn2.Close()
	s5ReadWriteRoundtrip(t, conn2, "preempt-after")
}
