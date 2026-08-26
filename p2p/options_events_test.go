package p2p_test

// Options 事件回调与单发接纳语义的黑盒回环测试：四个事件（OnListenReady/
// OnAdmit/OnAdmitDone/OnPeerConnected）在对应时机触发、tid 贯穿一致；单发
// 接纳 = 宿主 Accept 一次后自行 Close——库不自动关闭已交付的连接，Close
// 后 Accept 返回错误。

import (
	"bufio"
	"sync"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/p2p"
)

// TestFacadeEventsFiredOnTiming 四事件时序钉住：OnListenReady 在 Listen
// 返回前触发；等待侧 OnAdmit → OnPeerConnected → OnAdmitDone(nil) 按
// 流水线顺序，tid 三处一致；拨号侧 OnPeerConnected 在 Dial 返回前触发。
func TestFacadeEventsFiredOnTiming(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-events-key")

	var mu sync.Mutex
	var order []string
	tidByStage := make(map[string]string)
	record := func(stage, tid string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, stage)
		tidByStage[stage] = tid
	}

	ready := make(chan struct{})
	listenCfg := cfg
	listenCfg.OnListenReady = func() { record("listen-ready", ""); closeOnceReady(ready) }
	listenCfg.OnAdmit = func(tid string) { record("admit", tid) }
	listenCfg.OnAdmitDone = func(tid string, err error) {
		if err != nil {
			t.Errorf("OnAdmitDone err: %v", err)
		}
		record("admit-done", tid)
	}
	listenCfg.OnPeerConnected = func(c *p2p.Conn) { record("peer-connected", c.Tid()) }

	dialCfg := cfg
	dialConnected := make(chan string, 1)
	dialCfg.OnPeerConnected = func(c *p2p.Conn) { dialConnected <- c.Tid() }

	ln, err := p2p.Listen(baseCtx, listenCfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatalf("OnListenReady not fired")
	}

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

	conn, err := p2p.Dial(baseCtx, dialCfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("events-ping\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-served; err != nil {
		t.Fatalf("server: %v", err)
	}

	// 拨号侧 OnPeerConnected 在 Dial 返回前触发、tid 与两侧一致。
	select {
	case dialTid := <-dialConnected:
		if dialTid != conn.Tid() {
			t.Fatalf("dial-side peer-connected tid %q != conn tid %q", dialTid, conn.Tid())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("dial-side OnPeerConnected not fired")
	}

	// 等待侧流水线收尾（admit-done 在协商完毕、交付 Accept 前触发）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(order)
		mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(order) < 4 {
		t.Fatalf("events fired: %v", order)
	}
	// 顺序：listen-ready 最先；等待侧 admit → peer-connected → admit-done。
	if order[0] != "listen-ready" {
		t.Fatalf("first event = %q, want listen-ready", order[0])
	}
	var seq []string
	for _, s := range order {
		if s != "listen-ready" {
			seq = append(seq, s)
		}
	}
	if len(seq) < 3 || seq[0] != "admit" || seq[1] != "peer-connected" || seq[2] != "admit-done" {
		t.Fatalf("wait-side event order: %v", seq)
	}
	tid := tidByStage["admit"]
	if tid == "" || tidByStage["peer-connected"] != tid || tidByStage["admit-done"] != tid {
		t.Fatalf("tid mismatch across events: %v", tidByStage)
	}
	if tid != conn.Tid() {
		t.Fatalf("event tid %q != dial conn tid %q", tid, conn.Tid())
	}
}

// closeOnceReady 辅助：只关一次 ready 通道（OnListenReady 必须只触发一次，
// 重复触发会在 close 上 panic 并被测试捕获）。
func closeOnceReady(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// TestSingleAdmissionHostClose 单发接纳语义：宿主 Accept 一次后自行
// Close——已交付的连接不随 Listener 关闭（库不自动关闭），Close 后
// Accept 返回错误。
func TestSingleAdmissionHostClose(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-single-key")
	cfg.Salt = "facade-custom-salt" // salt 可覆盖：两侧一致即可会合

	ln, err := p2p.Listen(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	accepted := make(chan *p2p.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	conn, err := p2p.Dial(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	var server *p2p.Conn
	select {
	case server = <-accepted:
	case <-time.After(30 * time.Second):
		t.Fatalf("Accept timed out")
	}

	// 宿主单发形态：Accept 一次即 Close 监听端。
	ln.Close()

	// 已交付连接不受 Listener 关闭影响（库不做自动关闭）。
	server.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("after-close\n")); err != nil {
		t.Fatalf("write after listener close: %v", err)
	}
	line, err := bufio.NewReader(server).ReadString('\n')
	if err != nil {
		t.Fatalf("accepted conn dead after listener close: %v", err)
	}
	if line != "after-close\n" {
		t.Fatalf("payload mismatch: %q", line)
	}
	server.Close()

	// Close 后 Accept 返回错误。
	if _, err := ln.Accept(); err == nil {
		t.Fatalf("Accept after Close must fail")
	}
}

// TestFacadePlainSuiteEcho plain 套件（构造期协商快照决策）经门面透出：
// 两侧以明文帧层完成协商与一行回显。
func TestFacadePlainSuiteEcho(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-plain-key")
	cfg.CipherSuite = "plain"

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
	if _, err := conn.Write([]byte("plain-ping\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if resp != "echo:plain-ping\n" {
		t.Fatalf("echo mismatch: %q", resp)
	}
	if err := <-served; err != nil {
		t.Fatalf("server: %v", err)
	}
}
