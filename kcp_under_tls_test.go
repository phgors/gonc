package gonc_test

// 工单 04 验收：LayerOrder=kcp-under-tls 的端到端回环——UDP 连接上先建
// KCP 会话、再在其上完成 TLS 1.2 握手，最后以 yamux 引擎承载多路复用
// 载荷。上游是回环 UDP socket 对（模拟打洞产物）；下游是 pkg/secure 与
// pkg/mux 的公共 API；不变量：ConnStack 必须呈现 kcp 在下、tls 在上的
// 叠加顺序，且默认（LayerOrder 为空）路径行为不变（由 pkg/secure 既有
// 测试守护）。

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/mux"
	"github.com/threatexpert/gonc/v4/pkg/secure"
)

// TestKCPUnderTLSYamuxPayloadRoundtrip 打洞形态 UDP 连接上的
// KCP→TLS1.2→yamux 三层叠加回环。
func TestKCPUnderTLSYamuxPayloadRoundtrip(t *testing.T) {
	// 构造互通的 UDP socket 对（模拟打洞产物：两个固定回环端口互相对拨，
	// 双向包都落在对端唯一的 socket 上）
	reserve := func() int {
		ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		port := ln.LocalAddr().(*net.UDPAddr).Port
		ln.Close()
		return port
	}
	serverPort, clientPort := reserve(), reserve()
	serverSide, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: serverPort},
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: clientPort})
	if err != nil {
		t.Fatalf("DialUDP(server): %v", err)
	}
	defer serverSide.Close()
	clientSide, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: clientPort},
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: serverPort})
	if err != nil {
		t.Fatalf("DialUDP(client): %v", err)
	}
	defer clientSide.Close()
	serverPeer := serverSide

	newCfg := func(isClient bool) *secure.NegotiationConfig {
		cfg := secure.NewNegotiationConfig()
		cfg.IsClient = isClient
		cfg.SecureLayer = "tls12"
		cfg.KcpWithUDP = true
		cfg.LayerOrder = secure.LayerOrderKCPUnderTLS
		cert, err := secure.GenerateECDSACertificate("loopback.test", "")
		if err != nil {
			t.Fatalf("GenerateECDSACertificate: %v", err)
		}
		cfg.Certs = []tls.Certificate{*cert}
		return cfg
	}

	type result struct {
		nconn *secure.NegotiatedConn
		err   error
	}
	clientCh, serverCh := make(chan result, 1), make(chan result, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go func() {
		nconn, err := secure.DoNegotiationContext(ctx, newCfg(true), clientSide, nil)
		clientCh <- result{nconn, err}
	}()
	go func() {
		nconn, err := secure.DoNegotiationContext(ctx, newCfg(false), serverPeer, nil)
		serverCh <- result{nconn, err}
	}()

	cRes := <-clientCh
	if cRes.err != nil {
		t.Fatalf("客户端 kcp-under-tls 协商失败: %v", cRes.err)
	}
	defer cRes.nconn.Close()
	sRes := <-serverCh
	if sRes.err != nil {
		t.Fatalf("服务端 kcp-under-tls 协商失败: %v", sRes.err)
	}
	defer sRes.nconn.Close()

	// 叠加顺序断言：kcp 在下、tls12 在上
	assertStack := func(stack []string) {
		var kcpIdx, tlsIdx int = -1, -1
		for i, name := range stack {
			switch name {
			case "kcp":
				kcpIdx = i
			case "tls12":
				tlsIdx = i
			}
		}
		if kcpIdx == -1 || tlsIdx == -1 {
			t.Fatalf("ConnStack 缺层: %v", stack)
		}
		if kcpIdx > tlsIdx {
			t.Fatalf("叠加顺序反了（kcp 应在 tls 之下）: %v", stack)
		}
	}
	assertStack(cRes.nconn.ConnStack)
	assertStack(sRes.nconn.ConnStack)

	// yamux 载荷回环：客户端开流写，服务端收流回显
	clientSess, err := mux.NewSession(cRes.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		t.Fatalf("yamux client session: %v", err)
	}
	defer clientSess.Close()
	serverSess, err := mux.NewSession(sRes.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		t.Fatalf("yamux server session: %v", err)
	}
	defer serverSess.Close()

	echoErr := make(chan error, 1)
	go func() {
		stream, err := serverSess.Accept()
		if err != nil {
			echoErr <- err
			return
		}
		_, err = io.Copy(stream, stream)
		stream.Close()
		echoErr <- err
	}()

	stream, err := clientSess.Open()
	if err != nil {
		t.Fatalf("yamux Open: %v", err)
	}
	defer stream.Close()

	payload := []byte("kcp-under-tls-yamux-payload")
	if _, err := stream.Write(payload); err != nil {
		t.Fatalf("yamux stream write: %v", err)
	}
	stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("yamux stream read: %v", err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatalf("回环载荷 = %q, want %q", string(buf), string(payload))
	}
}
