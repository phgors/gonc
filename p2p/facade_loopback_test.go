package p2p_test

// 门面（Listen/Dial）的黑盒回环测试：信令经 NewSignal 注入回环 hub，STUN
// 走本地假应答器——不碰真 broker、不碰公网。只打门面导出面：Listen 侧
// Accept、Dial 侧拨通、双向写一行回显；tid 元数据随连接对象走。常驻等待
// 语义由第二条拨号接入成功钉住（同 Listener 连续 Accept）。

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	pionstun "github.com/pion/stun/v3"
	"github.com/threatexpert/gonc/v3/p2p"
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

// 会合派生输入的测试约定值：显式经 Options 传入——库不持默认
//（SessionKey/Salt 必填、前缀归调用方决定），与生产 gonc 约定同形。
const (
	facadeTestSalt   = "facade-loop-salt"
	facadeTestPrefix = "nat-exchange-wait/"
)

// newLoopbackFacadeCfg 组装一份回环驱动的门面配置（假 STUN + 回环信令）。
func newLoopbackFacadeCfg(t *testing.T, sessionKey string) (context.Context, p2p.Options) {
	t.Helper()
	stunTCP, stunUDP := startFakeSTUNResponder(t)
	settings := p2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	ctx, cancel := context.WithTimeout(
		p2p.WithSessionSettings(context.Background(), settings), 90*time.Second)
	t.Cleanup(cancel)

	hub := p2p.NewLoopbackSignalHub()
	newSignal := func(ctx context.Context, logWriter io.Writer) (p2p.SignalingSession, error) {
		return hub.NewSession(ctx, io.Discard)
	}
	return ctx, p2p.Options{
		Network:         "tcp",
		SessionKey:      sessionKey,
		Salt:            facadeTestSalt,
		WaitTopicPrefix: facadeTestPrefix,
		NewSignal:       newSignal,
	}
}

// TestListenDialEchoOverLoopbackSignal 门面 tracer：Listen 侧 Accept 到
// 协商完毕的连接、Dial 侧拨通同型连接，双向写一行回显；tid 元数据双侧
// 一致；连接对象可直接读写（协商已在返回前完成）。第二条拨号钉住常驻
// 等待语义（同一 Listener 连续接纳，无冷却窗口）。
func TestListenDialEchoOverLoopbackSignal(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-loop-key")

	ln, err := p2p.Listen(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// 等待侧：每条接入连接做「读一行 → 回显一行」。
	type serverResult struct {
		tid string
		err error
	}
	served := make(chan serverResult, 2)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := ln.Accept()
			if err != nil {
				served <- serverResult{err: err}
				return
			}
			go func(c *p2p.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					served <- serverResult{err: err}
					return
				}
				if _, werr := c.Write([]byte("echo:" + line)); werr != nil {
					served <- serverResult{err: werr}
					return
				}
				served <- serverResult{tid: c.Tid()}
			}(conn)
		}
	}()

	dialTids := make(chan string, 2)
	roundTrip := func(payload string) {
		t.Helper()
		conn, err := p2p.Dial(baseCtx, cfg)
		if err != nil {
			t.Fatalf("Dial(%q): %v", payload, err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := conn.Write([]byte(payload + "\n")); err != nil {
			t.Fatalf("write %q: %v", payload, err)
		}
		resp, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("read echo for %q: %v", payload, err)
		}
		if resp != "echo:"+payload+"\n" {
			t.Fatalf("echo mismatch: got %q, want %q", resp, "echo:"+payload+"\n")
		}
		if conn.Tid() == "" {
			t.Fatalf("Dial conn tid is empty")
		}
		if conn.RemoteAddr() == nil {
			t.Fatalf("Dial conn RemoteAddr is nil")
		}
		dialTids <- conn.Tid()
	}

	roundTrip("facade-ping-1")
	roundTrip("facade-ping-2")

	// tid 元数据双侧一致：每条会话的 Dial 侧 tid 与 Accept 侧 tid 相同，
	// 两条会话的 tid 互异。
	tids := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case r := <-served:
			if r.err != nil {
				t.Fatalf("server round %d: %v", i, r.err)
			}
			if r.tid == "" {
				t.Fatalf("server round %d: accepted conn tid is empty", i)
			}
			tids[r.tid] = true
		case <-time.After(30 * time.Second):
			t.Fatalf("server round %d timed out", i)
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case tid := <-dialTids:
			if !tids[tid] {
				t.Fatalf("dial tid %q not seen on accept side", tid)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("dial tid %d missing", i)
		}
	}
	if len(tids) != 2 {
		t.Fatalf("expected 2 distinct session tids, got %d", len(tids))
	}
}
