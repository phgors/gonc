package apps

// 交付点（handleNegotiatedConnection）的进程内驱动测试：ss 套件协商连接
// 在 net.Pipe 上构造（无握手交互），stdin 探针注入后不再依赖进程终端——
// 此前该函数因直查 os.Stdin.Stat 而零测试。

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// TestHandleNegotiatedConnectionStdioDelivery console ↔ 协商连接双向字节
// 互传；两端关闭后交付点返回 0。
func TestHandleNegotiatedConnectionStdioDelivery(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	newCfg := func(isClient bool) *secure.NegotiationConfig {
		cfg := secure.NewNegotiationConfig()
		intent := secure.NegotiationIntent{
			IsClient: isClient,
			KeyType:  "ECDHE",
			Key:      "0123456789abcdef0123456789abcdef",
		}
		if err := intent.ApplyTo(cfg); err != nil {
			t.Fatalf("apply intent: %v", err)
		}
		return cfg
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	nA, err := secure.DoNegotiationContext(ctx, newCfg(true), c1, nil)
	if err != nil {
		t.Fatalf("negotiate A: %v", err)
	}
	defer nA.Close()
	nB, err := secure.DoNegotiationContext(ctx, newCfg(false), c2, nil)
	if err != nil {
		t.Fatalf("negotiate B: %v", err)
	}
	defer nB.Close()

	consoleClient, consoleServer := net.Pipe()
	ncconfig := newSessionConfig(io.Discard)
	ncconfig.ConsoleMode = true
	ncconfig.runtime.stdinCharDevice = func() bool { return false }

	statsIn := termout.NewProgressStats()
	statsOut := termout.NewProgressStats()
	result := make(chan int, 1)
	go func() {
		result <- handleNegotiatedConnection(consoleClient, ncconfig, nA, statsIn, statsOut)
	}()

	// console → 交付点 → nA → 对端 nB
	if err := consoleServer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("console deadline: %v", err)
	}
	go consoleServer.Write([]byte("ping-from-console"))
	if err := nB.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("nB deadline: %v", err)
	}
	buf := make([]byte, 64)
	n, err := nB.Read(buf)
	if err != nil {
		t.Fatalf("nB read: %v", err)
	}
	if string(buf[:n]) != "ping-from-console" {
		t.Fatalf("console→peer payload mismatch: %q", buf[:n])
	}

	// 对端 nB → nA → 交付点 → console
	if err := nB.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("nB write deadline: %v", err)
	}
	if _, err := nB.Write([]byte("pong-from-peer")); err != nil {
		t.Fatalf("nB write: %v", err)
	}
	n, err = consoleServer.Read(buf)
	if err != nil {
		t.Fatalf("console read: %v", err)
	}
	if string(buf[:n]) != "pong-from-peer" {
		t.Fatalf("peer→console payload mismatch: %q", buf[:n])
	}

	// 两端关闭后交付点应自然返回 0（半关闭 + 60s 收尾兜底之内）。
	consoleServer.Close()
	nB.Close()
	select {
	case code := <-result:
		if code != 0 {
			t.Fatalf("delivery point returned %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("delivery point did not return after both ends closed")
	}

	if !ncconfig.runtime.isReady() {
		t.Fatal("session runtime was not marked ready by the delivery point")
	}
	if got := ncconfig.runtime.connectionCount(); got != 0 {
		t.Fatalf("inflight connection count after return: %d, want 0", got)
	}
}
