// Command xmlinker-minimal 演示以 gonc v4 公共库完成一条最小可用链路，
// 是 xmlinker（或任何外部 module）接入 gonc 的参考骨架：
//
//	信令（SignalingSession 接缝）→ 打洞（Easy_P2P_MPWithOptions）→
//	加密协商（kcp-under-tls：UDP 路径 KCP 在底、TLS1.2 在上）→
//	多路复用（mux.NewSession，yamux 引擎）→
//	SOCKS5 原语挂流（客户端 ServeProxyOnTunnel / 服务端 HandleSocks5ClientOnStream）。
//
// 本示例在单进程内同时扮演两端（两个 goroutine 各执一端），全链路回环
// 跑通即验收（main_test.go 守护）。拆成真实的两个进程时：
//
//   - 信令从 LoopbackSignalHub（内存回环）换成 MQTTSignalSession 或按
//     easyp2p.SignalingSession 接缝自研的 adapter——两端通过同一口令
//     sessionKey 在信令侧会合，之后的所有步骤逐行不变；
//   - 打洞与协商两端对称执行，互补角色由 IsClient 区分；
//   - 数据面按业务需要替换 serveSocks5Streams / socks5ConnectOver。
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

// sessionKey 是两端约定的会话口令，贯穿全链路的三重身份：
// ① 信令会合的会话标识（打洞双方凭它找到彼此）；② PSK 证书派生种子
// （两端派生出同一密钥，TLS 握手时互相校验，防中间人）；③ 加密层
// 密钥材料来源。生产环境请用强随机口令（参考 easyp2p 的 "." 生成形态）。
const sessionKey = "xmlinker-minimal-demo-key"

// run 串起全链路并在两端之间完成一次 SOCKS5 CONNECT 回环。
// 上游是 main/守护测试注入的日志 writer；下游是 pkg/easyp2p、pkg/secure、
// pkg/mux、pkg/socks5 四个公共包；不变量：两端每一步角色互补（信令
// 双会话、打洞双执行、协商 IsClient 互反、mux 会话互反），任何一步
// 失败即整体失败并经 defer 收拢全部已建资源。
func run(logWriter io.Writer) error {
	logger := log.New(logWriter, "[demo] ", log.LstdFlags|log.Lmsgprefix)
	// 全链路总预算：打洞通常数秒、协商与回环毫秒级，60s 足够容纳
	// 最坏情况（生日悖论打洞多回合重试）；ctx 会传导进打洞与协商内部。
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// ─────────────────────────────────────────────────────────────────────
	// 1) 信令：打洞双方交换地址信息的前置通道。
	//
	// LoopbackSignalHub 是 easyp2p.SignalingSession 接缝的确定性内存参考
	// 实现：一个 hub 内创建的任意两个 session 互通，无网络依赖、时序
	// 确定，适合单进程演示与测试。生产环境二选一：
	//   - MQTT 参考实现：easyp2p.NewMQTTSignalSession（随包公共化迁出）；
	//   - 自研 adapter：实现 SignalingSession 接口（Wait/Register/Publish
	//     语义见 pkg/easyp2p/signaling.go 的接缝注释），例如 xmlinker 的
	//     自有 WSS 信令。
	// 每端各持一个 session；hub 本身不是协议参与方，只是中转。
	// ─────────────────────────────────────────────────────────────────────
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

	// ─────────────────────────────────────────────────────────────────────
	// 2) 打洞：在信令配合下产出一条两端直连的裸连接。
	//
	// Easy_P2P_MPWithOptions 内部完成四件事，调用方无需逐个编排：
	//   STUN 判型 → 加密地址交换（ECDHE，产物即 P2PConnInfo.SharedKey）
	//   → 候选规划器（排序剪枝）→ TCP/UDP 穿透执行器（含生日悖论打洞）。
	//
	// network 传 "udp4" 是刻意选择：后续 kcp-under-tls 叠加顺序要求 UDP
	// 承载（KCP 是 UDP 上的可靠传输）；若走默认 TCP 直连，把 network 换
	// 成 "tcp4" 并在协商配置去掉 KcpWithUDP/LayerOrder 即可。
	//
	// 两端在同一 sessionKey 上对称执行；正常形态返回一条连接
	// （Conns[0]，多路径形态会有多条）。RelayUsed 标记是否回落到了中继。
	// ─────────────────────────────────────────────────────────────────────
	type punchResult struct {
		connInfo *easyp2p.P2PConnInfo
		err      error
	}
	clientCh, serverCh := make(chan punchResult, 1), make(chan punchResult, 1)
	go func() {
		connInfo, err := easyp2p.Easy_P2P_MPWithOptions(ctx, "udp4", sessionKey, easyp2p.EasyP2PMPOptions{
			Signal: clientSignal, // 注入信令会话（归调用方所有，函数不代管关闭）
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

	// ─────────────────────────────────────────────────────────────────────
	// 3) 加密协商：把打洞产出的裸连接逐层升级为加密连接。
	//
	// 证书用 GenerateECDSACertificate(sni, psk) 生成：psk 非空时私钥由
	// 口令确定性派生（DeriveECDSAPrivateKey），两端同口令 → 同密钥 →
	// 同公钥。配合 KeyType=PSK，TLS 握手阶段双方用 VerifyPeerCertificate
	// 比对"对端证书公钥是否等于本端口令派生公钥"，一致即证明对端持有
	// 同一口令（防中间人）。v4 也可换 RSA 派生：GenerateRSAPSKCertificate
	// + DeriveAlgorithm="RSA"，互验语义相同。
	//
	// 叠加顺序 LayerOrder=kcp-under-tls（v4 新增，默认空值是反序的
	// KCP-over-DTLS/dss）：先在 UDP 上建 KCP 可靠会话（doKCP 内部已为
	// tls 预留 MTU），再在 KCP 之上做 TLS1.2 握手。最终 ConnStack 自顶
	// 向下为 [tls12, kcp, 原始 UDP]。
	//
	// 协商成功的 NegotiatedConn 额外携带 KeyingMaterial（TLS 导出的
	// 32 字节材料）——本示例第 5 步把它交给 SOCKS5 数据面作为 UDP 中继
	// 的对称加密密钥（TCP 路径不消费它）。
	// ─────────────────────────────────────────────────────────────────────
	cert, err := secure.GenerateECDSACertificate("xmlinker-minimal", sessionKey)
	if err != nil {
		return fmt.Errorf("cert: %w", err)
	}
	newNegotiation := func(isClient bool) *secure.NegotiationConfig {
		cfg := secure.NewNegotiationConfig()          // 旋钮先快照为库默认值
		cfg.IsClient = isClient                       // TLS 角色互反：一端 client 一端 server
		cfg.SecureLayer = "tls12"                     // TLS1.2；也可 "tls13"/"dtls" 等
		cfg.KcpWithUDP = true                         // UDP 承载时叠加 KCP 会话（前提）
		cfg.LayerOrder = secure.LayerOrderKCPUnderTLS // KCP 在底、TLS 在上（v4 新增）
		cfg.KeyType = "PSK"                           // Key 字段按口令语义使用
		cfg.Key = sessionKey                          // 与对端一致 → 互验通过
		cfg.Certs = []tls.Certificate{*cert}          // 两端共用同一张派生证书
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
	defer cNego.nconn.Close() // Close 一次收拢全部层（TLS→KCP→UDP）
	sNego := <-serverNego
	if sNego.err != nil {
		return fmt.Errorf("server negotiate: %w", sNego.err)
	}
	defer sNego.nconn.Close()
	logger.Printf("negotiated: stack=%v (kcp under tls)", sNego.nconn.ConnStack)

	// ─────────────────────────────────────────────────────────────────────
	// 4) 多路复用：在单条加密连接上开出多条并发流。
	//
	// mux.NewSession 的 Config 收口引擎差异：默认 smux（ADR-0004），本示例
	// 显式选 yamux 展示可选引擎。同一连接两端必须互补角色——协商层的
	// IsClient 已天然给出：client 端会话为 dialer（Open 主动开流），server
	// 端为 acceptor（Accept 收流）。KeepAliveTimeout 单位秒，10s 失联即判死。
	// ─────────────────────────────────────────────────────────────────────
	clientSess, err := mux.NewSession(cNego.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		return fmt.Errorf("yamux client: %w", err)
	}
	defer clientSess.Close() // 关闭整个会话及其全部流
	serverSess, err := mux.NewSession(sNego.nconn, mux.Config{Engine: mux.EngineYamux, KeepAliveTimeout: 10})
	if err != nil {
		return fmt.Errorf("yamux server: %w", err)
	}
	defer serverSess.Close()

	// ─────────────────────────────────────────────────────────────────────
	// 5) SOCKS5 原语挂流：数据面两端各挂一个 pkg/socks5 入口。
	//
	// 客户端侧 ServeProxyOnTunnel(config, conn, keyingMaterial, stream, ...)：
	//   conn 是"本地应用连接"，stream 是 mux 流。它先 Peek 首字节分流
	//   SOCKS5/HTTP，完成代理握手后把目标封装为隧道协议行
	//   "tcp://host:port\n" 写进 stream，收到 "OK\n" 即双向桥接。
	//
	// 服务端侧 HandleSocks5ClientOnStream(config, stream)：逐条服务对端
	//   打开的流——读隧道请求行 → 按 ACL 约束拨号目标 → 回 "OK\n" → 桥接。
	//
	// 本示例用 net.Pipe 的两端分别扮演"本地应用"（localApp，示例代码
	// 直接对它讲 SOCKS5）和 ServeProxyOnTunnel 的 conn 入参（appSide）；
	// xmlinker 接入时把 localApp 换成真实业务连接即可。keyingMaterial
	// 仅在 UDP ASSOCIATE 路径被消费（中继口加密），TCP CONNECT 传零值
	// 亦可，此处传协商产物以示完整。
	// ─────────────────────────────────────────────────────────────────────
	echoAddr, err := startEcho()
	if err != nil {
		return err
	}

	// 服务端：接受循环逐条分发（真实场景按需换编排策略，如上游代理、
	// DNS 旁路等——参考 internal/apps 的 linkagent 形态）。
	streamErr := make(chan error, 1)
	go func() {
		streamErr <- serveSocks5Streams(serverSess)
	}()

	// 客户端：开一条 mux 流并挂上 ServeProxyOnTunnel。
	stream, err := clientSess.Open()
	if err != nil {
		return fmt.Errorf("yamux open: %w", err)
	}
	defer stream.Close()

	appSide, localApp := net.Pipe()
	defer appSide.Close()
	go socks5.ServeProxyOnTunnel(&socks5.Socks5uConfig{Logger: log.New(io.Discard, "", 0)},
		appSide, cNego.nconn.KeyingMaterial, stream, nil)

	// 以 SOCKS5 客户端身份对 localApp 发起 CONNECT（目标为回环 echo 服务），
	// 成功后 conn 即为一条"经隧道到达 echo"的普通连接。
	conn, err := socks5ConnectOver(localApp, echoAddr)
	if err != nil {
		return fmt.Errorf("socks5 connect: %w", err)
	}
	defer conn.Close()

	// 载荷回环验证：payload 的完整字节路径为
	//   localApp → appSide →(SOCKS5 CONNECT 封装)→ mux 流 →
	//   [kcp-under-tls 加密连接] → 对端 mux 流 → 拨号 echo → 原路返回。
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

	// 服务端接受循环的退出只接受两类结果：正常关闭（会话被 defer 关闭
	// 后 Accept 返回 ErrClosed）与短暂等待窗口内的静默——其余视为异常。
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

// serveSocks5Streams 是隧道服务端的接受循环。
// 上游是 mux 会话的对端来流；下游是 HandleSocks5ClientOnStream 的
// 逐流处理（读隧道请求行→拨号→桥接）；不变量：每条流独立 goroutine
// 服务，接受循环只在会话关闭时退出（返回的 error 由调用方裁决）。
// xmlinker 自建数据面时以此为骨架：策略差异（上游代理、DNS 旁路、
// BIND 端口仲裁等）应在这一层叠加，而非改 pkg/socks5 原语。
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

// socks5ConnectOver 在一条连接上完成 SOCKS5 客户端侧最小握手并返回该
// 连接（此后按普通 net.Conn 收发即为隧道流量）。
// 上游是本地应用（示例中为 net.Pipe 的一端）；下游是对端的
// ServeProxyOnTunnel（SOCKS5 服务端语义）；不变量：仅使用无鉴权方法
// （AUTH_NO_AUTH），四步时序与 RFC 1928 一致——
//
//	① 问候：VER=5、方法数=1、方法=NO AUTHENTICATION REQUIRED；
//	② 方法选择：读服务端回选（VER + 选中方法），非 NO_AUTH 即失败；
//	③ 请求：SendSocks5RequestHeader 发 CONNECT 命令头（ATYP 按目标
//	  形态自动选择 IPv4/IPv6/域名）；
//	④ 响应：ReadSocks5Response 解析并校验应答码（非 0x00 报错）。
//
// 需要用户名/密码鉴权时，改用 Socks5Client（pkg/socks5 的完整客户端，
// 含鉴权、BIND 与 UDP ASSOCIATE）。
func socks5ConnectOver(conn net.Conn, target string) (net.Conn, error) {
	// ① 问候（3 字节：版本、方法数、无鉴权方法）
	if _, err := conn.Write([]byte{socks5.SOCKS5_VERSION, 1, socks5.AUTH_NO_AUTH}); err != nil {
		return nil, fmt.Errorf("greeting: %w", err)
	}
	// ② 方法选择应答（2 字节：版本、选中方法）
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
	// ③ CONNECT 请求头（复用 pkg/socks5 的客户端编解码原语）
	if _, err := socks5.SendSocks5RequestHeader(conn, socks5.CMD_CONNECT, host, port); err != nil {
		return nil, fmt.Errorf("request header: %w", err)
	}
	// ④ 应答解析（内部校验 REP=0x00，返回 BND.ADDR 供需要者使用）
	if _, err := socks5.ReadSocks5Response(conn); err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	return conn, nil
}

// startEcho 在回环地址启动一个 TCP echo 服务（原样回送收到的全部字节），
// 作为 SOCKS5 CONNECT 的回环验证目标；返回监听地址。监听句柄随进程
// 生命周期存续，示例场景无需显式关闭。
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

// main 以 stderr 为诊断日志跑一次全链路，成功打印一行 OK。
// 可直接 `go run ./examples/xmlinker-minimal` 体验；守护测试
// （main_test.go）以 io.Discard 静默跑同一入口。
func main() {
	if err := run(os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("xmlinker-minimal: OK")
}
