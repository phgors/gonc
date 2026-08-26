package p2p

// 接纳器（acceptor）的进程内特征化测试：信令走回环 hub，呼叫端用
// mqttHelloSession 原样驱动（SYN@/ACK@ 协议零改动是本改造的不变量）。
// 钉死三条接纳语义：认领与 ACK 交付、重复 SYN 幂等（不建双流水线）、
// 超限丢弃且不记去重（空位后呼叫端重发可补上）。

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// 会合派生输入的测试约定值：显式经配置传入——库不持默认（salt 必填、
// wait 主题前缀归调用方决定），与生产 gonc 约定同形。
const (
	acceptorTestSalt   = "mqtt-topic-gonc-wait"
	acceptorTestPrefix = "nat-exchange-wait/"
)

// startTestAcceptor 起一个挂在回环 hub 上的接纳器；PeerDial 记录 tid 并
// 可选阻塞（gate 关闭时拨号挂起，用于钉住额度占用）。
type acRecorder struct {
	mu    sync.Mutex
	tids  []string
	gate  chan struct{} // nil = 不阻塞
	unblk chan struct{} // 非 nil 时每次 PeerDial 在此等待放行
}

func (r *acRecorder) dial(ctx context.Context, tid string, _ SignalingSession) {
	r.mu.Lock()
	r.tids = append(r.tids, tid)
	r.mu.Unlock()
	if r.unblk != nil {
		<-r.unblk
	}
}

func (r *acRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tids)
}

func (r *acRecorder) releaseOne() { r.unblk <- struct{}{} }

func startTestAcceptor(t *testing.T, hub *LoopbackSignalHub, maxInFlight int, rec *acRecorder) *waitAcceptor {
	t.Helper()
	ctx := context.Background()
	a, err := startWaitAcceptor(ctx, waitAcceptorConfig{
		SessionUID:      "acceptor-characterization",
		Salt:            acceptorTestSalt,
		WaitTopicPrefix: acceptorTestPrefix,
		LogWriter:       io.Discard,
		MaxInFlight:     maxInFlight,
		NewSignal: func(ctx context.Context, w io.Writer) (SignalingSession, error) {
			return hub.NewSession(ctx, io.Discard)
		},
		PeerDial: rec.dial,
	})
	if err != nil {
		t.Fatalf("startWaitAcceptor: %v", err)
	}
	t.Cleanup(a.Close)
	return a
}

// helloOnce 起一个新回环会话跑一次完整 mqttHelloSession（真 SYN@/ACK@）。
func helloOnce(t *testing.T, hub *LoopbackSignalHub, timeout time.Duration) (tid string, err error) {
	t.Helper()
	ctx := context.Background()
	signal, serr := hub.NewSession(ctx, io.Discard)
	if serr != nil {
		return "", serr
	}
	defer signal.Close()
	tid, _, err = mqttHelloSession(ctx, "acceptor-characterization", acceptorTestSalt, acceptorTestPrefix, "", HelloPayload{}, timeout, io.Discard, signal)
	return tid, err
}

// TestWaitAcceptorClaimsAndAcksHello 单对端全流程：hello 收到 ACK（会合
// 完成）⇔ 接纳器认领该 tid 并派生一条流水线。
func TestWaitAcceptorClaimsAndAcksHello(t *testing.T) {
	hub := NewLoopbackSignalHub()
	rec := &acRecorder{}
	startTestAcceptor(t, hub, 2, rec)

	tid, err := helloOnce(t, hub, 10*time.Second)
	if err != nil {
		t.Fatalf("hello side rendezvous: %v", err)
	}
	// ACK 已回：PeerDial 必已带着同一 tid 被调用。
	deadline := time.Now().Add(5 * time.Second)
	for rec.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := rec.count(); got != 1 {
		t.Fatalf("PeerDial 调用 %d 次, want 1", got)
	}
	rec.mu.Lock()
	got := rec.tids[0]
	rec.mu.Unlock()
	if got != tid {
		t.Fatalf("认领 tid %q != hello tid %q", got, tid)
	}
}

// TestWaitAcceptorDuplicateSynIdempotent 重复 SYN 幂等：hello 收到 ACK 后
// 仍在保活窗口内重发同 tid 的 SYN——接纳器只重发 ACK，不建第二条流水线；
// 此后新 tid 照常认领（接纳器未被毒化）。
func TestWaitAcceptorDuplicateSynIdempotent(t *testing.T) {
	hub := NewLoopbackSignalHub()
	rec := &acRecorder{}
	startTestAcceptor(t, hub, 2, rec)

	tid, err := helloOnce(t, hub, 10*time.Second)
	if err != nil {
		t.Fatalf("hello side rendezvous: %v", err)
	}
	waitDialCount(t, rec, 1)

	// 手工重放同 tid 的 SYN（模拟呼叫端保活重发/ACK 丢失）。
	ctx := context.Background()
	signal, serr := hub.NewSession(ctx, io.Discard)
	if serr != nil {
		t.Fatalf("loopback session: %v", serr)
	}
	defer signal.Close()
	uid := deriveKeyForTopic(acceptorTestSalt, "acceptor-characterization")
	topicSalt := acceptorTestPrefix + uid
	if _, err := mqttSecurePublishWithSession(ctx, signal, "SYN@"+tid, topicSalt, "acceptor-characterization", 5*time.Second, -1); err != nil {
		t.Fatalf("replay SYN: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("重复 SYN 后 PeerDial 调用 %d 次, want 1（幂等被破坏）", got)
	}

	// 新 tid 的新会话照常认领——去重缓存没有误伤后来者。
	if _, err := helloOnce(t, hub, 10*time.Second); err != nil {
		t.Fatalf("second hello rendezvous: %v", err)
	}
	waitDialCount(t, rec, 2)
}

// TestWaitAcceptorOverCapDropAndReclaim 超限语义：MaxInFlight=1 且首条
// 流水线挂起时，第二个对端的 SYN 被丢弃（hello 会合超时失败）；额度
// 释放后同一呼叫端重发即被捡起。
func TestWaitAcceptorOverCapDropAndReclaim(t *testing.T) {
	hub := NewLoopbackSignalHub()
	rec := &acRecorder{unblk: make(chan struct{})}
	startTestAcceptor(t, hub, 1, rec)
	// 门闩兜底先于 a.Close（LIFO）：Fatalf 后放行全部挂起的流水线，
	// 否则 Close 等在飞流水线与门闩互锁成死锁。
	t.Cleanup(func() { close(rec.unblk) })

	if _, err := helloOnce(t, hub, 10*time.Second); err != nil {
		t.Fatalf("first hello rendezvous: %v", err)
	}
	waitDialCount(t, rec, 1) // 流水线 #1 挂起，额度占满

	// 第二个对端：会合窗口内 SYN 全被丢弃 → hello 超时失败。
	if _, err := helloOnce(t, hub, 2*time.Second); err == nil {
		t.Fatal("额度占满时第二次 hello 竟然会合成功（超限丢弃失效）")
	}
	if got := rec.count(); got != 1 {
		t.Fatalf("超限期间 PeerDial 调用 %d 次, want 1", got)
	}

	rec.releaseOne() // 流水线 #1 结束，额度空出
	if _, err := helloOnce(t, hub, 10*time.Second); err != nil {
		t.Fatalf("额度释放后的重发会合: %v", err)
	}
	waitDialCount(t, rec, 2)
}

// TestWaitAcceptorSingleAdmission 单发形态：首个认领后停止接纳，第二个
// 对端的 SYN 无人认领（hello 超时失败）。
func TestWaitAcceptorSingleAdmission(t *testing.T) {
	hub := NewLoopbackSignalHub()
	ctx := context.Background()
	rec := &acRecorder{}
	a, err := startWaitAcceptor(ctx, waitAcceptorConfig{
		SessionUID:      "acceptor-characterization",
		Salt:            acceptorTestSalt,
		WaitTopicPrefix: acceptorTestPrefix,
		LogWriter:       io.Discard,
		MaxInFlight:     2,
		SingleAdmission: true,
		NewSignal: func(ctx context.Context, w io.Writer) (SignalingSession, error) {
			return hub.NewSession(ctx, io.Discard)
		},
		PeerDial: rec.dial,
	})
	if err != nil {
		t.Fatalf("startWaitAcceptor: %v", err)
	}
	t.Cleanup(a.Close)

	if _, err := helloOnce(t, hub, 10*time.Second); err != nil {
		t.Fatalf("first hello rendezvous: %v", err)
	}
	waitDialCount(t, rec, 1)

	if _, err := helloOnce(t, hub, 2*time.Second); err == nil {
		t.Fatal("单发形态下第二次 hello 竟然会合成功（接纳未停止）")
	}
	if got := rec.count(); got != 1 {
		t.Fatalf("PeerDial 调用 %d 次, want 1", got)
	}
}

// waitDialCount 轮询等待 PeerDial 计数达到 want（超时即失败）。
func waitDialCount(t *testing.T, rec *acRecorder, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rec.count() == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("PeerDial 计数未达到 %d（当前 %d）", want, rec.count())
}

// 编译期钉住：日志短形只取 salt 前 6 字符（进度前缀同源）。
func TestShortTid(t *testing.T) {
	if got := ShortTid("0123456789;cs=tls"); got != "012345" {
		t.Fatalf("ShortTid = %q, want %q", got, "012345")
	}
	if got := ShortTid("abc"); got != "abc" {
		t.Fatalf("ShortTid 短串应原样: %q", got)
	}
	if !strings.HasPrefix("0123456789", ShortTid("0123456789;cs=tls")) {
		t.Fatal("ShortTid 必须是 tid 的前缀（可读性锚点）")
	}
}
