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
	port := reserveLoopbackPort(t)
	entryAddr := fmt.Sprintf("127.0.0.1:%d", port)

	entryConn, agentConn := net.Pipe()
	t.Cleanup(func() {
		entryConn.Close()
		agentConn.Close()
	})

	agentCfg := &AppMuxConfig{
		AppMode: "linkagent",
		Engine:  "smux",
		Logger:  log.New(io.Discard, "", 0),
	}
	if tuneAgent != nil {
		tuneAgent(agentCfg)
	}
	go App_mux_main_withconfig(agentConn, agentCfg)

	linkCfg := &AppMuxConfig{
		AppMode:        "link",
		LinkLocalConf:  fmt.Sprintf(lConf, port),
		LinkRemoteConf: "none",
		Engine:         "smux",
		Logger:         log.New(io.Discard, "", 0),
	}
	go App_mux_main_withconfig(entryConn, linkCfg)

	awaitTCPReady(t, entryAddr)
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
