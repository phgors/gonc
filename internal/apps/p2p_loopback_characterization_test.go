package apps

// P2P 会合建连链路的进程内特征化测试：信令走回环 hub（信令 seam 的
// 内存 adapter），STUN 走本地假应答器——不碰真 broker、不碰公网。
// 候选的 LAN 地址落在 127.0.0.1，TCP 穿透在同机完成；密码套件走 ss
// （ECDHE），协商后双向字节互传钉死整条 穿透→协商 链路。

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"testing"
	"time"

	pionstun "github.com/pion/stun/v3"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// startFakeSTUNResponder 在 127.0.0.1 上起一对（TCP/UDP）假 STUN 应答器，
// 对任何 BindingRequest 一律回应公网映射 203.0.113.10:45678（公网段地址
// 才能通过 validateNatIP；端口为定值，双端 NAT 候选一致）。
func startFakeSTUNResponder(t *testing.T) (tcpAddr, udpAddr string) {
	t.Helper()
	respond := func(payload []byte) []byte {
		req := &pionstun.Message{Raw: append([]byte(nil), payload...)}
		if err := req.Decode(); err != nil {
			return nil
		}
		resp := pionstun.MustBuild(
			pionstun.NewTransactionIDSetter(req.TransactionID),
			pionstun.BindingSuccess,
			&pionstun.XORMappedAddress{IP: net.ParseIP("203.0.113.10"), Port: 45678},
		)
		return resp.Raw
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake STUN tcp: %v", err)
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
				header := make([]byte, 20)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				body := make([]byte, int(header[2])<<8|int(header[3]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if resp := respond(append(header, body...)); resp != nil {
					c.Write(resp)
				}
			}(conn)
		}
	}()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake STUN udp: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := respond(buf[:n]); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()

	return ln.Addr().String(), pc.LocalAddr().String()
}

// TestP2PSessionOverLoopbackSignal 用回环信令驱动完整建连：双端
// Easy_P2P_MPWithOptions（地址交换 + 规划 + TCP 穿透）→ p2pSecureNegotiation
// （ss 套件）→ 协商连接双向字节互传。角色互补断言钉住规划器的镜像收敛。
func TestP2PSessionOverLoopbackSignal(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)

	settings := easyp2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	ctx, cancel := context.WithTimeout(
		easyp2p.WithSessionSettings(context.Background(), settings), 90*time.Second)
	defer cancel()

	hub := easyp2p.NewLoopbackSignalHub()
	sigA, err := hub.NewSession(ctx, io.Discard)
	if err != nil {
		t.Fatalf("loopback session A: %v", err)
	}
	defer sigA.Close()
	sigB, err := hub.NewSession(ctx, io.Discard)
	if err != nil {
		t.Fatalf("loopback session B: %v", err)
	}
	defer sigB.Close()

	const sessionUID = "loopback-characterization"
	dial := func(signal easyp2p.SignalingSession) (*easyp2p.P2PConnInfo, error) {
		return easyp2p.Easy_P2P_MPWithOptions(ctx, "tcp", sessionUID,
			easyp2p.EasyP2PMPOptions{Signal: signal, LogWriter: io.Discard})
	}

	type outcome struct {
		info *easyp2p.P2PConnInfo
		err  error
	}
	chA, chB := make(chan outcome, 1), make(chan outcome, 1)
	go func() { i, e := dial(sigA); chA <- outcome{i, e} }()
	go func() { i, e := dial(sigB); chB <- outcome{i, e} }()

	resA, resB := <-chA, <-chB
	if resA.err != nil {
		t.Fatalf("peer A dial: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("peer B dial: %v", resB.err)
	}
	if resA.info.IsClient == resB.info.IsClient {
		t.Fatalf("roles not complementary: both IsClient=%v", resA.info.IsClient)
	}

	newOpts := func() *P2PSessionOptions {
		return &P2PSessionOptions{
			Ctx:            ctx,
			SessionKey:     "characterization-session-key",
			NegotiationCfg: secure.NewNegotiationConfig(),
			Logger:         log.New(io.Discard, "", 0),
			LogWriter:      io.Discard,
		}
	}
	nA, err := p2pSecureNegotiation(newOpts(), resA.info, "ss")
	if err != nil {
		t.Fatalf("peer A negotiation: %v", err)
	}
	defer nA.Close()
	nB, err := p2pSecureNegotiation(newOpts(), resB.info, "ss")
	if err != nil {
		t.Fatalf("peer B negotiation: %v", err)
	}
	defer nB.Close()

	deadline := time.Now().Add(10 * time.Second)
	nA.SetDeadline(deadline)
	nB.SetDeadline(deadline)

	payload := []byte("ping over loopback-signaled p2p session")
	if _, err := nA.Write(payload); err != nil {
		t.Fatalf("A write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(nB, buf); err != nil {
		t.Fatalf("B read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("A→B payload mismatch: %q", buf)
	}

	echo := []byte("pong")
	if _, err := nB.Write(echo); err != nil {
		t.Fatalf("B write: %v", err)
	}
	buf2 := make([]byte, len(echo))
	if _, err := io.ReadFull(nA, buf2); err != nil {
		t.Fatalf("A read: %v", err)
	}
	if string(buf2) != string(echo) {
		t.Fatalf("B→A payload mismatch: %q", buf2)
	}
}

// startLoopbackS5S 薄包 startS5SListenerNotify：每会话结束发信号——
// 拨号直穿成功后未用中继被清理时，对应 :s5s 会话结束即发信号。
func startLoopbackS5S(t *testing.T) (host, port string, relayGone chan struct{}) {
	t.Helper()
	gone := make(chan struct{}, 8)
	addr := startS5SListenerNotify(t, newS5STestConfig(), func() { gone <- struct{}{} })
	h, p, _ := net.SplitHostPort(addr)
	return h, p, gone
}

// TestDialP2PFullChainOverLoopbackSignal 会合 seam 贯通后的全链特征化：
// 等待侧接纳器（SYN@ 认领 → ACK@ → dialP2PFromSalt）与呼叫侧 dialP2P
// （MQTTHelloSession → dialP2PFromSalt）在回环 hub 上跑通 穿透（规划器
// 问答 + TCP 执行器）→ 安全协商（hello 载荷携带的 cs=ss 意图）→ 双向
// 字节互传；双端各配一个进程内 SOCKS5 中继，直穿成功后未用中继必须被
// 清理（服务端会话结束信号钉死）。
func TestDialP2PFullChainOverLoopbackSignal(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)

	settings := easyp2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	ctx, cancel := context.WithTimeout(
		easyp2p.WithSessionSettings(context.Background(), settings), 90*time.Second)
	defer cancel()

	relayHost, relayPort, relayGone := startLoopbackS5S(t)
	relayCfg := &ProxyClientConfig{
		Prot:       "socks5",
		Network:    "tcp",
		ServerHost: relayHost,
		ServerPort: relayPort,
		Logger:     log.New(io.Discard, "", 0),
	}

	hub := easyp2p.NewLoopbackSignalHub()
	newSignal := func(ctx context.Context, logWriter io.Writer) (easyp2p.SignalingSession, error) {
		return hub.NewSession(ctx, io.Discard)
	}
	baseOpts := func() *P2PSessionOptions {
		return &P2PSessionOptions{
			Ctx:     ctx,
			Network: "tcp",
			// 中继回退形态（--relay-fallback 同款）：先直连探测后中继
			// 两轮合并；直穿成功后中继未用必须被清理。
			SessionKey:     "fullchain-characterization",
			RelayConfig:    relayCfg,
			FallbackRelay:  true,
			NegotiationCfg: secure.NewNegotiationConfig(),
			Logger:         log.New(io.Discard, "", 0),
			LogWriter:      io.Discard,
			NewSignal:      newSignal,
		}
	}
	optsA := baseOpts() // 等待侧：salt（tid）携带对端 hello 载荷
	optsB := baseOpts()
	optsB.SendHello = true
	optsB.ShadowStream = true // 与其广播的 cs=ss 保持同一决策（constructors 的对齐契约）
	optsB.HelloPayload = easyp2p.HelloPayload{Control: []string{"cs=ss"}}

	type outcome struct {
		conn *secure.NegotiatedConn
		err  error
	}
	// 等待侧：接纳器常驻，每认领一个 SYN 派生一条 dialP2PFromSalt 流水线。
	chA := make(chan outcome, 1)
	acc, err := easyp2p.StartWaitAcceptor(ctx, easyp2p.WaitAcceptorConfig{
		SessionUID:  optsA.SessionKey,
		LogWriter:   io.Discard,
		MaxInFlight: 2,
		NewSignal:   newSignal,
		PeerDial: func(ctx context.Context, tid string, signal easyp2p.SignalingSession) {
			conn, err := dialP2PFromSalt(ctx, optsA, tid, true, signal, newP2PReportSessionID())
			chA <- outcome{conn, err}
		},
	})
	if err != nil {
		t.Fatalf("StartWaitAcceptor: %v", err)
	}
	t.Cleanup(acc.Close)

	chB := make(chan outcome, 1)
	go func() { c, e := dialP2P(optsB); chB <- outcome{c, e} }()

	resA, resB := <-chA, <-chB
	if resA.err != nil {
		t.Fatalf("wait-side pipeline: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("hello-side dialP2P: %v", resB.err)
	}
	nA, nB := resA.conn, resB.conn
	defer nA.Close()
	defer nB.Close()

	// 直穿成功：双端各自的未用中继（SOCKS5 控制连接）必须已被清理。
	for i := 0; i < 2; i++ {
		select {
		case <-relayGone:
		case <-time.After(10 * time.Second):
			t.Fatalf("未用中继第 %d 条控制连接未被清理", i+1)
		}
	}

	deadline := time.Now().Add(10 * time.Second)
	nA.SetDeadline(deadline)
	nB.SetDeadline(deadline)

	payload := []byte("fullchain over loopback rendezvous")
	if _, err := nA.Write(payload); err != nil {
		t.Fatalf("A write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(nB, buf); err != nil {
		t.Fatalf("B read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("A→B payload mismatch: %q", buf)
	}

	echo := []byte("ack")
	if _, err := nB.Write(echo); err != nil {
		t.Fatalf("B write: %v", err)
	}
	buf2 := make([]byte, len(echo))
	if _, err := io.ReadFull(nA, buf2); err != nil {
		t.Fatalf("A read: %v", err)
	}
	if string(buf2) != string(echo) {
		t.Fatalf("B→A payload mismatch: %q", buf2)
	}
}

// TestRunP2PSessionWaitAcceptorResident 等待侧常驻会话级测试：runP2PSession
// （WaitRendezvous）走接纳器，第一条会话断开后第二条**立即**接入成功——
// 不再有旧串行循环的 2 秒冷却与重拨窗口（行为升级的正面断言）；会合段
// （SYN@/ACK@/salt）在回环 hub 上完整重演，信令源为接纳器独占的长会话。
func TestRunP2PSessionWaitAcceptorResident(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)

	settings := easyp2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	baseCtx, baseCancel := context.WithTimeout(
		easyp2p.WithSessionSettings(context.Background(), settings), 90*time.Second)
	defer baseCancel()

	hub := easyp2p.NewLoopbackSignalHub()
	newSignal := func(ctx context.Context, logWriter io.Writer) (easyp2p.SignalingSession, error) {
		return hub.NewSession(ctx, io.Discard)
	}

	// 等待端（常驻接纳）：交付回调做「读一条→回显」并把消息上报测试。
	echoed := make(chan string, 4)
	optsA := &P2PSessionOptions{
		Ctx:            baseCtx,
		Network:        "tcp",
		SessionKey:     "keepopen-loop-key",
		WaitRendezvous: true,
		KeepOpen:       true,
		NegotiationCfg: secure.NewNegotiationConfig(),
		Logger:         log.New(io.Discard, "", 0),
		LogWriter:      io.Discard,
		NewSignal:      newSignal,
		HandleConnection: func(_ net.Conn, nconn *secure.NegotiatedConn, _, _ *termout.ProgressStats) int {
			nconn.SetDeadline(time.Now().Add(30 * time.Second))
			buf := make([]byte, 64)
			n, err := nconn.Read(buf)
			if err != nil {
				return 0
			}
			if _, werr := nconn.Write(buf[:n]); werr == nil {
				echoed <- string(buf[:n])
			}
			return 0
		},
	}

	ctxA, cancelA := context.WithCancel(baseCtx)
	optsA.Ctx = ctxA
	sessionDone := make(chan int, 1)
	go func() { sessionDone <- runP2PSession(nil, optsA) }()

	// 发起端：两次独立拨号（各自新 salt）。
	optsB := &P2PSessionOptions{
		Ctx:            baseCtx,
		Network:        "tcp",
		SessionKey:     "keepopen-loop-key",
		SendHello:      true,
		ShadowStream:   true,
		HelloPayload:   easyp2p.HelloPayload{Control: []string{"cs=ss"}},
		NegotiationCfg: secure.NewNegotiationConfig(),
		Logger:         log.New(io.Discard, "", 0),
		LogWriter:      io.Discard,
		NewSignal:      newSignal,
	}

	dialAndEcho := func(payload string) {
		t.Helper()
		nconn, err := dialP2P(optsB)
		if err != nil {
			t.Fatalf("dialP2P(%q): %v", payload, err)
		}
		defer nconn.Close()
		nconn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := nconn.Write([]byte(payload)); err != nil {
			t.Fatalf("write %q: %v", payload, err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(nconn, buf); err != nil {
			t.Fatalf("read echo for %q: %v", payload, err)
		}
		if string(buf) != payload {
			t.Fatalf("echo mismatch: got %q want %q", buf, payload)
		}
	}

	// 第一条会话：建连→互传→关闭。
	dialAndEcho("first-session")
	select {
	case msg := <-echoed:
		if msg != "first-session" {
			t.Fatalf("等待端收到 %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待端未收到第一条消息")
	}

	// 第二条会话：断开后立即发起——接纳器常驻，无冷却窗口即须接入。
	dialAndEcho("second-session")
	select {
	case msg := <-echoed:
		if msg != "second-session" {
			t.Fatalf("等待端收到 %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("等待端未收到第二条消息（接纳器未常驻？）")
	}

	// 收尾：停掉常驻会话，断言返回码。
	cancelA()
	select {
	case code := <-sessionDone:
		if code != 0 {
			t.Fatalf("runP2PSession 返回 %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("常驻会话未随 ctx 取消退出")
	}
}

// TestRunP2PSessionParallelAdmissionStress 并发接纳压测（ADR 0013 场景）：
// 8 台"设备"同窗并发发起（其中 2 台不带控制段——旧 L 形态兼容面），常驻
// 等待端全部并行接纳、各自独立建连并完成「写一行→回显」——不断言精确
// 耗时（防 flaky），只断言全部建立且互不阻塞。
func TestRunP2PSessionParallelAdmissionStress(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)

	settings := easyp2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	baseCtx, baseCancel := context.WithTimeout(
		easyp2p.WithSessionSettings(context.Background(), settings), 120*time.Second)
	defer baseCancel()

	hub := easyp2p.NewLoopbackSignalHub()
	newSignal := func(ctx context.Context, logWriter io.Writer) (easyp2p.SignalingSession, error) {
		return hub.NewSession(ctx, io.Discard)
	}

	echoed := make(chan string, 16)
	optsA := &P2PSessionOptions{
		Ctx:            baseCtx,
		Network:        "tcp",
		SessionKey:     "parallel-stress-key",
		WaitRendezvous: true,
		KeepOpen:       true,
		// 等待侧默认套件 ss：与不带控制段的旧形态对端（不广播 cs）对齐。
		ShadowStream:   true,
		NegotiationCfg: secure.NewNegotiationConfig(),
		Logger:         log.New(io.Discard, "", 0),
		LogWriter:      io.Discard,
		NewSignal:      newSignal,
		HandleConnection: func(_ net.Conn, nconn *secure.NegotiatedConn, _, _ *termout.ProgressStats) int {
			nconn.SetDeadline(time.Now().Add(60 * time.Second))
			buf := make([]byte, 64)
			n, err := nconn.Read(buf)
			if err != nil {
				return 0
			}
			if _, werr := nconn.Write(buf[:n]); werr == nil {
				echoed <- string(buf[:n])
			}
			return 0
		},
	}
	sessionDone := make(chan int, 1)
	go func() { sessionDone <- runP2PSession(nil, optsA) }()
	t.Cleanup(func() {
		select {
		case <-sessionDone:
		case <-time.After(10 * time.Second):
		}
	})

	// 8 台设备同窗并发：前 6 台广播 cs=ss，后 2 台不带控制段（旧形态，
	// 等待侧回落自身默认套件）。
	const total = 8
	dialErr := make(chan error, total)
	for i := 0; i < total; i++ {
		i := i
		go func() {
			opts := &P2PSessionOptions{
				Ctx:            baseCtx,
				Network:        "tcp",
				SessionKey:     "parallel-stress-key",
				SendHello:      true,
				NegotiationCfg: secure.NewNegotiationConfig(),
				Logger:         log.New(io.Discard, "", 0),
				LogWriter:      io.Discard,
				NewSignal:      newSignal,
			}
			payload := fmt.Sprintf("stress-peer-%d", i)
			if i < total-2 {
				// 新形态：广播 cs=ss。
				opts.ShadowStream = true
				opts.HelloPayload = easyp2p.HelloPayload{Control: []string{"cs=ss"}}
			} else {
				// 旧形态：不带控制段，两侧靠默认套件对齐（ss）。
				opts.ShadowStream = true
			}
			nconn, err := dialP2P(opts)
			if err != nil {
				dialErr <- fmt.Errorf("peer %d dial: %w", i, err)
				return
			}
			defer nconn.Close()
			nconn.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := nconn.Write([]byte(payload)); err != nil {
				dialErr <- fmt.Errorf("peer %d write: %w", i, err)
				return
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(nconn, buf); err != nil {
				dialErr <- fmt.Errorf("peer %d read echo: %w", i, err)
				return
			}
			if string(buf) != payload {
				dialErr <- fmt.Errorf("peer %d echo mismatch: %q", i, buf)
			}
		}()
	}

	// 全部 8 条消息都在时限内回显，且无任何拨号侧错误。
	got := make(map[string]bool)
	deadline := time.After(90 * time.Second)
	for len(got) < total {
		select {
		case msg := <-echoed:
			got[msg] = true
		case err := <-dialErr:
			t.Fatal(err)
		case <-deadline:
			t.Fatalf("仅 %d/%d 台设备完成接入互传（并行接纳被阻塞？）", len(got), total)
		}
	}
}
