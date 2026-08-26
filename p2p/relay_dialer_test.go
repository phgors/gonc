package p2p_test

// 中继拨号器（relay dialer）通用缝的黑盒测试：假中继（内存/本机 UDP
// 实现）经 Options.RelayDialer 注入——执行器层钉住「中继通道承载探测与
// 打洞」，门面层钉住「回退注入 + 直穿成功后未用中继被清理」的契约。

import (
	"bufio"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/p2p"
)

// fakeRelayDialer 假中继拨号器：DialPacketConn 返回一条本机 UDP 通道
// （中继的等价替身——不涉及任何具体中继协议），并统计关闭次数以钉住
// 「未用中继必须被清理」的契约。
type fakeRelayDialer struct {
	dialed atomic.Int32
	closed atomic.Int32
}

// DialPacketConn 实现 RelayDialer：建一条本机 UDP 通道。
func (f *fakeRelayDialer) DialPacketConn(ctx context.Context) (net.PacketConn, error) {
	f.dialed.Add(1)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	uc := pc.(*net.UDPConn)
	return &trackedPacketConn{UDPConn: uc, dialer: f}, nil
}

// trackedPacketConn 包装 *net.UDPConn：Close 计数回拨号器。嵌具体类型
// 而非 PacketConn 接口——执行器对共享中继通道用 SetReadDeadline 打断
// 读循环（UDPSessionDialer.Close），接口形态会让断言静默失效导致挂死。
type trackedPacketConn struct {
	*net.UDPConn
	dialer *fakeRelayDialer
}

// Close 关底层通道并计数。
func (t *trackedPacketConn) Close() error {
	t.dialer.closed.Add(1)
	return t.UDPConn.Close()
}

// TestExecutorRelayCarriedTraversalOverLoopback 执行器层：回环信令 +
// 中继独占形态（无回退两轮：探测与打洞全程走中继通道），双端
// Easy_P2P_MPWithOptions 互拨成功——中继通道作为传输底座可用。
func TestExecutorRelayCarriedTraversalOverLoopback(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)
	settings := p2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	ctx, cancel := context.WithTimeout(
		p2p.WithSessionSettings(context.Background(), settings), 60*time.Second)
	defer cancel()

	hub := p2p.NewLoopbackSignalHub()
	dialer := &fakeRelayDialer{}
	openRelay := func() (*p2p.RelayPacketConn, func()) {
		pc, err := dialer.DialPacketConn(ctx)
		if err != nil {
			t.Fatalf("fake relay dial: %v", err)
		}
		return &p2p.RelayPacketConn{PacketConn: pc}, func() { pc.Close() }
	}

	dial := func() (*p2p.P2PConnInfo, func()) {
		relay, done := openRelay()
		info, err := p2p.Easy_P2P_MPWithOptions(ctx, "udp", "relay-carried-loop",
			p2p.EasyP2PMPOptions{Signal: mustLoopbackSession(t, hub), LogWriter: io.Discard, RelayConn: relay})
		if err != nil {
			done()
			t.Fatalf("relay-carried dial: %v", err)
		}
		return info, done
	}

	type outcome struct {
		info *p2p.P2PConnInfo
		done func()
	}
	chA, chB := make(chan outcome, 1), make(chan outcome, 1)
	go func() { i, d := dial(); chA <- outcome{i, d} }()
	go func() { i, d := dial(); chB <- outcome{i, d} }()
	resA, resB := <-chA, <-chB
	defer resA.done()
	defer resB.done()
	if resA.info.IsClient == resB.info.IsClient {
		t.Fatalf("roles not complementary")
	}
}

// TestFacadeRelayFallbackUnusedCleaned 门面层：回退形态（直连探测 +
// 中继探测两轮合并）注入假中继，直穿成功后连接照常回显，且未用的
// 中继通道（两侧各一条）必须已被关闭——中继缝的清理契约。
func TestFacadeRelayFallbackUnusedCleaned(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-relay-key")
	dialer := &fakeRelayDialer{}
	cfg.RelayDialer = dialer
	cfg.RelayFallback = true

	ln, err := p2p.Listen(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	served := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			served <- err
			return
		}
		_, err = conn.Write([]byte("echo:" + line))
		served <- err
	}()

	conn, err := p2p.Dial(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("relay-fallback-ping\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if resp != "echo:relay-fallback-ping\n" {
		t.Fatalf("echo mismatch: %q", resp)
	}
	if err := <-served; err != nil {
		t.Fatalf("server: %v", err)
	}

	// 直穿成功：两侧（监听流水线 + 拨号）各拨一条中继，全部未用被清理。
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if dialer.closed.Load() >= 2 && dialer.dialed.Load() == dialer.closed.Load() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := dialer.closed.Load(); got < 2 {
		t.Fatalf("unused relay conns not cleaned: dialed=%d closed=%d", dialer.dialed.Load(), got)
	}
}

// mustLoopbackSession 建一条挂在 hub 上的回环信令会话（失败即 Fatal）。
func mustLoopbackSession(t *testing.T, hub *p2p.LoopbackSignalHub) p2p.SignalingSession {
	t.Helper()
	s, err := hub.NewSession(context.Background(), io.Discard)
	if err != nil {
		t.Fatalf("loopback session: %v", err)
	}
	return s
}
