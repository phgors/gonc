package easyp2p

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func loopbackSessionPair(t *testing.T) (SignalingSession, SignalingSession) {
	t.Helper()
	hub := NewLoopbackSignalHub()
	a, err := hub.NewSession(context.Background(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hub.NewSession(context.Background(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})
	return a, b
}

// 回合同步（round>0）此前只能靠真实 broker，现在经内存回环可配对测试。
func TestRoundSyncPairsOverLoopbackSignaling(t *testing.T) {
	clientSession, serverSession := loopbackSessionPair(t)
	clientCtx := &p2PSessionContext{Signal: clientSession}
	serverCtx := &p2PSessionContext{Signal: serverSession}

	clientErr := make(chan error, 1)
	go func() {
		clientErr <- mqtt_P2P_Round_Sync(context.Background(), "loopback-uid", clientCtx, true, 1, 5*time.Second, io.Discard)
	}()

	// 给客户端一点时间先订阅并发布，验证等待侧能与已发布消息会合。
	time.Sleep(100 * time.Millisecond)
	err := mqtt_P2P_Round_Sync(context.Background(), "loopback-uid", serverCtx, false, 1, 5*time.Second, io.Discard)
	if err != nil {
		t.Fatalf("server round sync failed: %v", err)
	}
	if err := <-clientErr; err != nil {
		t.Fatalf("client round sync failed: %v", err)
	}
}

func TestSecureExchangeMutualOverLoopbackSignaling(t *testing.T) {
	a, b := loopbackSessionPair(t)

	aErr := make(chan error, 1)
	aRecv := make(chan string, 1)
	go func() {
		recv, _, err := mQTT_SecureExchangeWithSession[string](context.Background(), a, eXMODE_mutual, "from-a", "gonc-exchange-sync", "loopback-uid", 5*time.Second, nil)
		aRecv <- recv
		aErr <- err
	}()

	time.Sleep(100 * time.Millisecond)
	recvB, _, err := mQTT_SecureExchangeWithSession[string](context.Background(), b, eXMODE_mutual, "from-b", "gonc-exchange-sync", "loopback-uid", 5*time.Second, nil)
	if err != nil {
		t.Fatalf("b exchange failed: %v", err)
	}
	if recvB != "from-a" {
		t.Fatalf("b received %q, want from-a", recvB)
	}
	if err := <-aErr; err != nil {
		t.Fatalf("a exchange failed: %v", err)
	}
	if got := <-aRecv; got != "from-b" {
		t.Fatalf("a received %q, want from-b", got)
	}
}

func TestSecureExchangeTimeoutOverLoopbackSignaling(t *testing.T) {
	a, _ := loopbackSessionPair(t)

	_, _, err := mQTT_SecureExchangeWithSession[string](context.Background(), a, eXMODE_waitOnly, "", "gonc-exchange-sync", "loopback-uid", 300*time.Millisecond, nil)
	if err == nil {
		t.Fatal("wait-only exchange without a peer = nil, want timeout error")
	}
	if !strings.Contains(err.Error(), "timeout waiting for remote data exchange") {
		t.Fatalf("timeout error = %v, want timeout waiting for remote data exchange", err)
	}
}

// 能力协商载荷（caps 随加密地址交换载荷同行）经内存回环可配对测试。
func TestAddressExchangeCapsOverLoopbackSignaling(t *testing.T) {
	a, b := loopbackSessionPair(t)

	send := exchangeAddressPayload{
		Addresses: []PunchingAddressInfo{{Network: "tcp4", NatType: "easy", Lan: "127.0.0.1:1", Nat: "127.0.0.1:1"}},
		Caps:      []string{capLANProbe, capCanonicalLANProbe, capMultiExitUDPPunch},
	}

	aErr := make(chan error, 1)
	aRecv := make(chan exchangeAddressPayload, 1)
	go func() {
		recv, _, err := mQTT_SecureExchangeWithSession[exchangeAddressPayload](context.Background(), a, eXMODE_mutual, send, "gonc-exchange-address", "loopback-uid", 5*time.Second, nil)
		aRecv <- recv
		aErr <- err
	}()

	time.Sleep(100 * time.Millisecond)
	recvB, _, err := mQTT_SecureExchangeWithSession[exchangeAddressPayload](context.Background(), b, eXMODE_mutual, send, "gonc-exchange-address", "loopback-uid", 5*time.Second, nil)
	if err != nil {
		t.Fatalf("b address exchange failed: %v", err)
	}
	if !hasCap(recvB.Caps, capMultiExitUDPPunch) {
		t.Fatalf("b negotiated caps = %v, want %s", recvB.Caps, capMultiExitUDPPunch)
	}
	if err := <-aErr; err != nil {
		t.Fatalf("a address exchange failed: %v", err)
	}
	if recvA := <-aRecv; !hasCap(recvA.Caps, capCanonicalLANProbe) {
		t.Fatalf("a negotiated caps = %v, want %s", recvA.Caps, capCanonicalLANProbe)
	}
}

func TestSecureExchangeCancelCauseOverLoopbackSignaling(t *testing.T) {
	a, _ := loopbackSessionPair(t)
	want := errors.New("candidate superseded")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(want)

	_, _, err := mQTT_SecureExchangeWithSession[string](ctx, a, eXMODE_waitOnly, "", "gonc-exchange-sync", "loopback-uid", 5*time.Second, nil)
	if !errors.Is(err, want) {
		t.Fatalf("canceled exchange error = %v, want %v", err, want)
	}
}

func TestSecureExchangeHandlerErrorOverLoopbackSignaling(t *testing.T) {
	a, b := loopbackSessionPair(t)
	wantErr := errors.New("bad payload")

	aErr := make(chan error, 1)
	aRecv := make(chan string, 1)
	go func() {
		recv, _, err := mQTT_SecureExchangeWithSession[string](context.Background(), a, eXMODE_mutual, "from-a", "gonc-exchange-sync", "loopback-uid", 5*time.Second, nil)
		aRecv <- recv
		aErr <- err
	}()

	// 等待 a 完成订阅后再启动 b，保证 b 的首份发布能命中 a 的等待方。
	time.Sleep(100 * time.Millisecond)
	_, _, err := mQTT_SecureExchangeWithSession[string](
		context.Background(), b, eXMODE_mutual, "from-b", "gonc-exchange-sync", "loopback-uid", 5*time.Second,
		func(string) (bool, error) { return false, wantErr })
	if !errors.Is(err, wantErr) {
		t.Fatalf("handler error = %v, want %v", err, wantErr)
	}
	if err := <-aErr; err != nil {
		t.Fatalf("a exchange failed: %v", err)
	}
	if got := <-aRecv; got != "from-b" {
		t.Fatalf("a received %q, want from-b", got)
	}
}
