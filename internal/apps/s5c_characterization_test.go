package apps

// SOCKS5 客户端（-x socks5://... 出网形态）特征化测试。
// socks5.Socks5Client 与真实的 :s5s 服务端在回环端口对打，
// 不依赖真实网络/真实代理/真实 broker。

import (
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v4/internal/termout"
	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

// startS5SListener 在回环地址上启动真实的 :s5s 服务端，返回监听地址。
func startS5SListener(t *testing.T, cfg *AppS5SConfig) string {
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
			go App_s5s_main_withconfig(conn, [32]byte{}, cfg, termout.NewProgressStats(), termout.NewProgressStats())
		}
	}()
	return ln.Addr().String()
}

func s5ClientTestConfig(t *testing.T, serverAddr, user, pass string) *socks5.ProxyClientConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(serverAddr)
	if err != nil {
		t.Fatalf("split server addr %q: %v", serverAddr, err)
	}
	return &socks5.ProxyClientConfig{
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

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, serverAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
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
		pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, serverAddr, "bob", "hunter2"))
		if err != nil {
			t.Fatalf("socks5.NewProxyClient: %v", err)
		}
		conn, err := pc.DialTimeout("tcp", echoAddr, 10*time.Second)
		if err != nil {
			t.Fatalf("DialTimeout: %v", err)
		}
		defer conn.Close()

		s5ReadWriteRoundtrip(t, conn, "s5c-authed")
	})

	t.Run("wrong credentials", func(t *testing.T) {
		pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, serverAddr, "bob", "wrong"))
		if err != nil {
			t.Fatalf("socks5.NewProxyClient: %v", err)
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

	pc, err := socks5.NewProxyClient(s5ClientTestConfig(t, serverAddr, "", ""))
	if err != nil {
		t.Fatalf("socks5.NewProxyClient: %v", err)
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
