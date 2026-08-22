// Command xmlinker-minimal 演示以 gonc v4 公共库完成一条最小可用链路：
// 打洞（LoopbackSignalHub 信令 + 回环网络）→ 加密协商（kcp-under-tls，
// UDP 路径 KCP 在底、TLS1.2 在上）→ 多路复用（yamux）→ SOCKS5 原语挂流
// （客户端 CONNECT 握手 / 服务端 HandleSocks5ClientOnStream 回源）。
// 全程单进程双端点回环跑通即为验收；xmlinker 接入时把两端拆到两个
// 进程、信令换成自有实现即可（SignalingSession 接缝）。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/easyp2p"
	"github.com/threatexpert/gonc/v4/pkg/mux"
	"github.com/threatexpert/gonc/v4/pkg/secure"
	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

// sessionKey 是两端约定的会话口令（生产环境请用强随机口令）。
const sessionKey = "xmlinker-minimal-demo-key"

// run 串起全链路并在两端之间完成一次 SOCKS5 CONNECT 回环。
func run(logWriter io.Writer) error {
	logger := log.New(logWriter, "[demo] ", log.LstdFlags|log.Lmsgprefix)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1) 信令：LoopbackSignalHub 是 SignalingSession 接缝的确定性内存
	//    参考实现；生产环境替换为 MQTT（MQTTSignalSession）或自有 adapter。
	hub := easyp2p.NewLoopbackSignalHub()
	clientSignal, err := hub.NewSession(ctx, logWriter)
	if err != nil {
		return fmt.Errorf("loopback signal (client): %w", err)
	}
	defer clientSignal.Close()
	serverSignal, err := hub.NewSession(ctx, logWriter)
	if err != nil {
		return fmt.Errorf("loopback signal (server): %w", err)
	}
	defer serverSignal.Close()

	// 2) 打洞：udp4 强制 UDP 路径（kcp-under-tls 组合要求 UDP 承载）
	type punchResult struct {
		connInfo *easyp2p.P2PConnInfo
		err      error
	}
	clientCh, serverCh := make(chan punchResult, 1), make(chan punchResult, 1)
	go func() {
		connInfo, err := easyp2p.Easy_P2P_MPWithOptions(ctx, "udp4", sessionKey, easyp2p.EasyP2PMPOptions{
			Signal: clientSignal,
		})
		clientCh <- punchResult{connInfo, err}
	}()
	go func() {
		connInfo, err := easyp2p.Easy_P2P_MPWithOptions(ctx, "udp4", sessionKey, easyp2p.EasyP2PMPOptions{
			Signal: serverSignal,
		})
		serverCh <- punchResult{connInfo, err}
	}()
	clientPunch := <-clientCh
	if clientPunch.err != nil {
		return fmt.Errorf("client punch: %w", clientPunch.err)
	}
	serverPunch := <-serverCh
	if serverPunch.err != nil {
		return fmt.Errorf("server punch: %w", serverPunch.err)
	}
	defer clientPunch.connInfo.Conns[0].Close()
	defer serverPunch.connInfo.Conns[0].Close()
	logger.Printf("punched: client(%v relay=%v) server(%v relay=%v)",
		clientPunch.connInfo.NetworksUsed, clientPunch.connInfo.RelayUsed,
		serverPunch.connInfo.NetworksUsed, serverPunch.connInfo.RelayUsed)

	// 3) 加密协商：kcp-under-tls（v4 新增叠加顺序），PSK 口令派生互证身份
	cert, err := secure.GenerateECDSACertificate("xmlinker-minimal", sessionKey)
	if err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	newNegotiation := func(isClient bool) *secure.NegotiationConfig {
		cfg := secure.NewNegotiationConfig()
		cfg.IsClient = isClient
		cfg.SecureLayer = "tls12"
		cfg.KcpWithUDP = true
		cfg.LayerOrder = secure.LayerOrderKCPUnderTLS
		cfg.KeyType = "PSK"
		cfg.Key = sessionKey
		cfg.Certs = []tls.Certificate{*cert}
		return cfg
	}

	type negoResult struct {
		nconn *secure.NegotiatedConn
		err   error
	}
	clientNego, serverNego := make(chan negoResult, 1), make(chan negoResult, 1)
	go func() {
		nconn, err := secure.DoNegotiationContext(ctx, newNegotiation(true), clientPunch.connInfo.Conns[0], nil)
		clientNego <- negoResult{nconn, err}
	}()
	go func() {
		nconn, err := secure.DoNegotiationContext(ctx, newNegotiation(false), serverPunch.connInfo.Conns[0], nil)
		serverNego <- negoResult{nconn, err}
	}()
	cNego := <-clientNego
	if cNego.err != nil {
		return fmt.Errorf("client negotiate: %w", cNego.err)
	}
	defer cNego.nconn.Close()
	sNego := <-serverNego
	if sNego.err != nil {
		return fmt.Errorf("server negotiate: %w", sNego.err)
	}
	defer sNego.nconn.Close()
	logger.Printf("negotiated: stack=%v (kcp under tls)", sNego.nconn.ConnStack)

	// 4) 多路复用：yamux 引擎（互补角色）
	clientSess, err := mux.NewSession(cNego.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		return fmt.Errorf("yamux client: %w", err)
	}
	defer clientSess.Close()
	serverSess, err := mux.NewSession(sNego.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		return fmt.Errorf("yamux server: %w", err)
	}
	defer serverSess.Close()

	// 5) SOCKS5 原语挂流：
	//    客户端侧 ServeProxyOnTunnel（SOCKS5/HTTP 首字节分流 → 隧道封装），
	//    服务端侧 HandleSocks5ClientOnStream（读隧道请求行 → 回源拨号）。
	//    本地应用连接用 net.Pipe 扮演（xmlinker 侧换成真实业务连接）。
	echoAddr, err := startEcho()
	if err != nil {
		return err
	}

	streamErr := make(chan error, 1)
	go func() {
		streamErr <- serveSocks5Streams(serverSess)
	}()

	stream, err := clientSess.Open()
	if err != nil {
		return fmt.Errorf("yamux open: %w", err)
	}
	defer stream.Close()

	appSide, localApp := net.Pipe()
	defer appSide.Close()
	go socks5.ServeProxyOnTunnel(&socks5.Socks5uConfig{Logger: log.New(io.Discard, "", 0)},
		appSide, cNego.nconn.KeyingMaterial, stream, nil)

	conn, err := socks5ConnectOver(localApp, echoAddr)
	if err != nil {
		return fmt.Errorf("socks5 connect: %w", err)
	}
	defer conn.Close()

	payload := []byte("xmlinker-minimal-roundtrip")
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("conn write: %w", err)
	}
	buf := make([]byte, len(payload))
	localApp.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(localApp, buf); err != nil {
		return fmt.Errorf("conn read: %w", err)
	}
	if string(buf) != string(payload) {
		return fmt.Errorf("payload = %q, want %q", string(buf), string(payload))
	}

	select {
	case err := <-streamErr:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("server streams: %w", err)
		}
	case <-time.After(3 * time.Second):
	}
	logger.Printf("roundtrip OK (%d bytes over kcp-under-tls + yamux + socks5 CONNECT)", len(payload))
	return nil
}

// serveSocks5Streams 用 pkg/socks5 的隧道流入口逐条服务对端打开的流：
// 读 "tcp://host:port" 请求行 → 拨号目标 → 双向桥接（xmlinker 自建数据
// 面时以此为骨架，编排策略自行替换）。
func serveSocks5Streams(sess *mux.Session) error {
	config := &socks5.Socks5uConfig{Logger: log.New(io.Discard, "", 0)}
	for {
		stream, err := sess.Accept()
		if err != nil {
			return err
		}
		go socks5.HandleSocks5ClientOnStream(config, stream)
	}
}

// socks5ConnectOver 在 mux 流上完成 SOCKS5 客户端侧最小握手：
// 无鉴权问候 → 方法选择应答 → CONNECT 请求头 → 响应解析。
func socks5ConnectOver(conn net.Conn, target string) (net.Conn, error) {
	if _, err := conn.Write([]byte{socks5.SOCKS5_VERSION, 1, socks5.AUTH_NO_AUTH}); err != nil {
		return nil, fmt.Errorf("greeting: %w", err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return nil, fmt.Errorf("method selection: %w", err)
	}
	if method[0] != socks5.SOCKS5_VERSION || method[1] != socks5.AUTH_NO_AUTH {
		return nil, fmt.Errorf("method selection rejected: %x", method)
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return nil, err
	}
	if _, err := socks5.SendSocks5RequestHeader(conn, socks5.CMD_CONNECT, host, port); err != nil {
		return nil, fmt.Errorf("request header: %w", err)
	}
	if _, err := socks5.ReadSocks5Response(conn); err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	return conn, nil
}

// startEcho 启动一个回环 TCP echo 服务。
func startEcho() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String(), nil
}

func main() {
	if err := run(os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("xmlinker-minimal: OK")
}
