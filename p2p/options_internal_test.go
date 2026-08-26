package p2p

// Options 默认值的白盒钉住测试：零值 Options 必须可用（网络/密钥/salt/
// 套件/并发上限各有默认），默认值本身是库契约的一部分——变更默认值必须
// 连同文档与测试一起改。

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/p2p/secure"
)

// TestOptionsDefaults 钉住零值 Options 归一化后的全部默认值。
func TestOptionsDefaults(t *testing.T) {
	got, err := Options{}.normalized()
	if err != nil {
		t.Fatalf("zero Options must be usable: %v", err)
	}
	if got.Network != "tcp" {
		t.Fatalf("default Network = %q, want tcp", got.Network)
	}
	if got.SessionKey != "gonc" {
		t.Fatalf("default SessionKey = %q, want gonc (DefaultSessionKey)", got.SessionKey)
	}
	if got.Salt != "mqtt-topic-gonc-wait" {
		t.Fatalf("default Salt = %q, want mqtt-topic-gonc-wait (DefaultSalt)", got.Salt)
	}
	if got.CipherSuite != "tls" {
		t.Fatalf("default CipherSuite = %q, want tls", got.CipherSuite)
	}
	if got.MaxInFlight != 16 {
		t.Fatalf("default MaxInFlight = %d, want 16", got.MaxInFlight)
	}
	if got.LogWriter == nil {
		t.Fatalf("default LogWriter must be io.Discard, got nil")
	}
}

// TestOptionsRejectsUnknownSuite 套件名拼错必须显式报错而非静默落入默认。
func TestOptionsRejectsUnknownSuite(t *testing.T) {
	if _, err := (Options{CipherSuite: "tlz"}).normalized(); err == nil {
		t.Fatalf("unknown cipher suite must be rejected")
	}
}

// TestNegotiateUsesNegotiationCfgSnapshot 协商快照透出钉住：plain 套件
// 沿用 Options.NegotiationCfg 的构造期决策——快照声明 PSK 密钥材料时，
// 协商落在 ss 层；快照被忽略则退化为空安全层。经 net.Pipe 双端真协商
// 断言最终 SecureLayer。
func TestNegotiateUsesNegotiationCfgSnapshot(t *testing.T) {
	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()

	snapshot := secure.NewNegotiationConfig()
	snapshot.KeyType = "PSK"
	snapshot.Key = "snapshot-psk-key"
	opts := Options{SessionKey: "snapshot-key", NegotiationCfg: snapshot}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := negotiate(ctx, opts, &P2PConnInfo{Conns: []net.Conn{cb}, IsClient: false}, "plain")
		done <- err
	}()
	nconn, err := negotiate(ctx, opts, &P2PConnInfo{Conns: []net.Conn{ca}, IsClient: true}, "plain")
	if err != nil {
		t.Fatalf("client negotiate: %v", err)
	}
	defer nconn.Close()
	if err := <-done; err != nil {
		t.Fatalf("server negotiate: %v", err)
	}
	if nconn.Config.SecureLayer != "ss" {
		t.Fatalf("negotiated SecureLayer = %q, want ss (snapshot PSK honored)", nconn.Config.SecureLayer)
	}
}
