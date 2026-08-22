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

	"github.com/threatexpert/gonc/v4/pkg/socks5"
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

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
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
		pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "carol", "s3cret"))
		if err != nil {
			t.Fatalf("socks5.NewProxyClient: %v", err)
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
		pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "carol", "nope"))
		if err != nil {
			t.Fatalf("socks5.NewProxyClient: %v", err)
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

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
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

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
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

// startTCPDNSServer 启动一个 DNS-over-TCP 应答器：读取 2 字节长度前缀的查询，
// 原样回送 2 字节长度前缀的固定响应。
func startTCPDNSServer(t *testing.T, cannedResponse []byte) string {
	t.Helper()
	dnsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("dns tcp listen: %v", err)
	}
	t.Cleanup(func() { dnsLn.Close() })
	go func() {
		for {
			conn, err := dnsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, int(lenBuf[0])<<8|int(lenBuf[1]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				resp := make([]byte, 2+len(cannedResponse))
				resp[0] = byte(len(cannedResponse) >> 8)
				resp[1] = byte(len(cannedResponse))
				copy(resp[2:], cannedResponse)
				_, _ = conn.Write(resp)
			}()
		}
	}()
	return dnsLn.Addr().String()
}

func TestMuxTunnel_DNSHijackWhenUpstreamLacksUDP(t *testing.T) {
	// linkagent 配置了不支持 UDP 的上游 SOCKS5 时进入 DNS-only 模式：
	// 经隧道发往 53 端口的 UDP 查询被改走 TCP 转发到 DNSForwardAddr，
	// 响应伪装成原 DNS 服务器地址经隧道返回。
	cannedResponse := []byte("dns-response-payload")
	dnsAddr := startTCPDNSServer(t, cannedResponse)

	upstreamCfg := newS5STestConfig()
	upstreamCfg.EnableUDP = false // 迫使 linkagent 回落到 DNS-only 模式
	upstreamAddr := startS5SListener(t, upstreamCfg)
	upstreamHost, upstreamPort, _ := net.SplitHostPort(upstreamAddr)

	entryAddr := startLinkTunnelOverPipe(t, "s5://127.0.0.1:%d", func(agentCfg *AppMuxConfig) {
		agentCfg.LinkAgentUpstreamConfig = &socks5.ProxyClientConfig{
			Logger:     log.New(io.Discard, "", 0),
			Prot:       "socks5",
			Network:    "tcp",
			ServerHost: upstreamHost,
			ServerPort: upstreamPort,
		}
		agentCfg.LinkAgentDNSForward = dnsAddr
	})

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, entryAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
	}
	conn, err := pc.DialTimeout("udp", "8.8.8.8:53", 15*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout udp through tunnel: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("dns-query-over-tunnel")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != string(cannedResponse) {
		t.Fatalf("dns payload = %q, want %q", string(buf[:n]), string(cannedResponse))
	}
}

func TestForwardDNSOverTCPFramesResponse(t *testing.T) {
	// linkagent DNS 劫持路径：UDP 53 查询经 TCP 转发到 DNSForwardAddr，
	// 响应被封装回 SOCKS5 UDP 帧（源地址伪装为客户端查询的 DNS 服务器）。
	cannedResponse := []byte("dns-response-payload")
	config := &socks5.Socks5uConfig{
		Logger:         log.New(io.Discard, "", 0),
		DNSForwardAddr: startTCPDNSServer(t, cannedResponse),
	}

	var frames [][]byte
	forwardDNSOverTCP(config, []byte("dns-query-payload"), "8.8.8.8", 53, 5*time.Second, func(frame []byte) {
		frames = append(frames, frame)
	})

	if len(frames) != 1 {
		t.Fatalf("writeFrame called %d times, want 1", len(frames))
	}
	frame := frames[0]
	frameLen := int(frame[0])<<8 | int(frame[1])
	if frameLen != len(frame)-2 {
		t.Fatalf("frame length prefix = %d, want %d", frameLen, len(frame)-2)
	}
	host, port, data, err := s5ParseUDPFrame(frame[2:])
	if err != nil {
		t.Fatalf("parse framed response: %v", err)
	}
	if host != "8.8.8.8" || port != 53 {
		t.Fatalf("frame source = %s:%d, want 8.8.8.8:53", host, port)
	}
	if string(data) != string(cannedResponse) {
		t.Fatalf("framed payload = %q, want %q", string(data), string(cannedResponse))
	}
}
