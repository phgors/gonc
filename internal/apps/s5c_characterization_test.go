package apps

// SOCKS5 客户端（-x socks5://... 出网形态）特征化测试。
// Socks5Client 与真实的 :s5s 服务端在回环端口对打，
// 不依赖真实网络/真实代理/真实 broker。

import (
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/termout"
)

// startS5SListener 在回环地址上启动真实的 :s5s 服务端，返回监听地址。
func startS5SListener(t *testing.T, cfg *AppS5SConfig) string {
	t.Helper()
	return startS5SListenerNotify(t, cfg, nil)
}

// startS5SListenerNotify 是带每会话结束通知的扩展形态——relay 清理观测
// （p2p_loopback）等需要知道 :s5s 会话何时结束的用例共用同一 harness。
func startS5SListenerNotify(t *testing.T, cfg *AppS5SConfig, onSessionDone func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("s5s listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				s5sAppMainWithConfig(c, [32]byte{}, cfg, termout.NewProgressStats(), termout.NewProgressStats())
				if onSessionDone != nil {
					onSessionDone()
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func s5ClientTestConfig(t *testing.T, serverAddr, user, pass string) *ProxyClientConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(serverAddr)
	if err != nil {
		t.Fatalf("split server addr %q: %v", serverAddr, err)
	}
	return &ProxyClientConfig{
		Logger:     log.New(io.Discard, "", 0),
		Prot:       "socks5",
		Network:    "tcp",
		ServerHost: host,
		ServerPort: port,
		User:       user,
		Pass:       pass,
	}
}

func TestS5Client_ConnectThroughStandaloneServer(t *testing.T) {
	serverAddr := startS5SListener(t, newS5STestConfig())
	echoAddr := startTCPEcho(t)

	pc, err := NewProxyClient(s5ClientTestConfig(t, serverAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout through SOCKS5: %v", err)
	}
	defer conn.Close()

	s5ReadWriteRoundtrip(t, conn, "s5c-connect-through-server")
}

func TestS5Client_UserPasswordAuth(t *testing.T) {
	serverCfg := newS5STestConfig()
	serverCfg.Username, serverCfg.Password = "bob", "hunter2"
	serverAddr := startS5SListener(t, serverCfg)
	echoAddr := startTCPEcho(t)

	t.Run("correct credentials", func(t *testing.T) {
		pc, err := NewProxyClient(s5ClientTestConfig(t, serverAddr, "bob", "hunter2"))
		if err != nil {
			t.Fatalf("NewProxyClient: %v", err)
		}
		conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("DialTimeout: %v", err)
		}
		defer conn.Close()

		s5ReadWriteRoundtrip(t, conn, "s5c-authed")
	})

	t.Run("wrong credentials", func(t *testing.T) {
		pc, err := NewProxyClient(s5ClientTestConfig(t, serverAddr, "bob", "wrong"))
		if err != nil {
			t.Fatalf("NewProxyClient: %v", err)
		}
		_, err = pc.DialTimeout("tcp", echoAddr, 10*time.Second)
		if err == nil {
			t.Fatal("DialTimeout succeeded with wrong credentials")
		}
		if !strings.Contains(err.Error(), "authentication failed") {
			t.Fatalf("error = %v, want authentication failure", err)
		}
	})
}

func TestS5Client_UDPAssociateThroughStandaloneServer(t *testing.T) {
	serverAddr := startS5SListener(t, newS5STestConfig())
	udpEcho := startUDPEcho(t)

	pc, err := NewProxyClient(s5ClientTestConfig(t, serverAddr, "", ""))
	if err != nil {
		t.Fatalf("NewProxyClient: %v", err)
	}
	target := fmt.Sprintf("127.0.0.1:%d", udpEcho.Port)
	conn, err := pc.DialTimeout("udp", target, 10*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout udp through SOCKS5: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("s5c-udp-payload")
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
