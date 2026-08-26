package p2p

// Options 归一化的白盒钉住测试：必填输入（会话密钥/salt）缺失即哨兵
// 错误——库不持默认密钥材料，归调用方决定；其余默认值本身是库契约的
// 一部分——变更默认值必须连同文档与测试一起改。

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/p2p/secure"
)

// TestOptionsDefaults 钉住 Options 归一化后的全部默认值。
func TestOptionsDefaults(t *testing.T) {
	got, err := Options{SessionKey: "key", Salt: "salt"}.normalized()
	if err != nil {
		t.Fatalf("Options with required fields must normalize: %v", err)
	}
	if got.Network != "tcp" {
		t.Fatalf("default Network = %q, want tcp", got.Network)
	}
	if got.CipherSuite != "tls" {
		t.Fatalf("default CipherSuite = %q, want tls", got.CipherSuite)
	}
	if got.MaxInFlight != 16 {
		t.Fatalf("default MaxInFlight = %d, want 16", got.MaxInFlight)
	}
	if got.WaitTopicPrefix != "" {
		t.Fatalf("default WaitTopicPrefix = %q, want empty (no prefix)", got.WaitTopicPrefix)
	}
	if got.Logger == nil || got.Logger.Writer() != io.Discard {
		t.Fatalf("default Logger must be silent (io.Discard)")
	}
}

// TestOptionsRequiresSessionKeyAndSalt 会话密钥与 salt 必填：缺失即哨兵
// 错误，不静默落入任何默认值。
func TestOptionsRequiresSessionKeyAndSalt(t *testing.T) {
	if _, err := (Options{}).normalized(); !errors.Is(err, ErrMissingSessionKey) {
		t.Fatalf("empty SessionKey must yield ErrMissingSessionKey, got %v", err)
	}
	if _, err := (Options{SessionKey: "key"}).normalized(); !errors.Is(err, ErrMissingSalt) {
		t.Fatalf("empty Salt must yield ErrMissingSalt, got %v", err)
	}
}

// TestOptionsRejectsUnknownSuite 套件名拼错必须显式报错而非静默落入默认。
func TestOptionsRejectsUnknownSuite(t *testing.T) {
	opts := Options{SessionKey: "key", Salt: "salt", CipherSuite: "tlz"}
	if _, err := opts.normalized(); err == nil {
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
