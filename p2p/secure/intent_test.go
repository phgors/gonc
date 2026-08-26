package secure

import (
	"context"
	"net"
	"strings"
	"testing"
)

// TestNegotiationIntentApplyTo 表驱动压住套件决策矩阵的全部行为分支：
// 四个调用点（nc 管线 / 代理客户端 / P2P 协商 / link-tls）的现产出都
// 在此表中钉死，改矩阵必须改表。
func TestNegotiationIntentApplyTo(t *testing.T) {
	type expect struct {
		SecureLayer   string
		KcpWithUDP    bool
		KcpEncryption bool
		Key           string
		KeyType       string
		IsClient      bool
	}
	cases := []struct {
		name   string
		intent NegotiationIntent
		want   expect
	}{
		// nc 管线（preinitNegotiationConfig）形态
		{"TCP+TLS", NegotiationIntent{UseTLS: true}, expect{"tls", false, false, "", "", false}},
		{"TCP+PSK", NegotiationIntent{KeyType: "PSK", Key: "k"}, expect{"ss", false, false, "k", "PSK", false}},
		{"UDP+TLS+KCP", NegotiationIntent{IsUDP: true, UseTLS: true, KCP: true}, expect{"dtls", true, false, "", "", false}},
		{"UDP+PSK+KCP（KCP 自带加密）", NegotiationIntent{IsUDP: true, KCP: true, KeyType: "PSK", Key: "k"}, expect{"", true, true, "k", "PSK", false}},
		{"UDP+PSK 无 KCP", NegotiationIntent{IsUDP: true, KeyType: "PSK", Key: "k"}, expect{"dss", false, false, "k", "PSK", false}},
		{"无密钥无 TLS 的 UDP+KCP", NegotiationIntent{IsUDP: true, KCP: true}, expect{"", true, false, "", "", false}},
		{"无密钥无 TLS 的 TCP", NegotiationIntent{}, expect{"", false, false, "", "", false}},
		// P2P 协商（p2pSecureNegotiation）形态
		{"P2P ss/UDP", NegotiationIntent{IsClient: true, IsUDP: true, KCP: true, KeyType: "ECDHE", Key: "e"}, expect{"dss", true, false, "e", "ECDHE", true}},
		{"P2P ss/TCP", NegotiationIntent{IsClient: true, KeyType: "ECDHE", Key: "e"}, expect{"ss", false, false, "e", "ECDHE", true}},
		{"P2P tls/UDP", NegotiationIntent{IsClient: true, IsUDP: true, UseTLS: true, TLSLayer: "tls13", KCP: true, KeyType: "PSK", Key: "s"}, expect{"dtls", true, false, "s", "PSK", true}},
		{"P2P tls/TCP（钉 1.3）", NegotiationIntent{IsClient: true, UseTLS: true, TLSLayer: "tls13", KeyType: "PSK", Key: "s"}, expect{"tls13", false, false, "s", "PSK", true}},
		// TLS 层名默认与显式
		{"TLSLayer 空默认 tls", NegotiationIntent{UseTLS: true, TLSLayer: ""}, expect{"tls", false, false, "", "", false}},
		{"TLSLayer 钉 tls12", NegotiationIntent{UseTLS: true, TLSLayer: "tls12"}, expect{"tls12", false, false, "", "", false}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewNegotiationConfig()
			if err := tc.intent.ApplyTo(cfg); err != nil {
				t.Fatalf("ApplyTo: %v", err)
			}
			got := expect{cfg.SecureLayer, cfg.KcpWithUDP, cfg.KcpEncryption, cfg.Key, cfg.KeyType, cfg.IsClient}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestNegotiationIntentApplyToErrors 意图自相矛盾必须报错而非静默产出
// 不可协商的配置。
func TestNegotiationIntentApplyToErrors(t *testing.T) {
	cases := []struct {
		name   string
		intent NegotiationIntent
	}{
		{"未知密钥形态", NegotiationIntent{KeyType: "RSA", Key: "k"}},
		{"密钥形态无材料", NegotiationIntent{KeyType: "PSK"}},
		{"TLS 意图配非 TLS 层名", NegotiationIntent{UseTLS: true, TLSLayer: "ss"}},
		{"TLS 意图拼错层名", NegotiationIntent{UseTLS: true, TLSLayer: "TLS13"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewNegotiationConfig()
			if err := tc.intent.ApplyTo(cfg); err == nil {
				t.Fatalf("expected error, got cfg %+v", cfg)
			}
		})
	}
}

// TestDoNegotiationContextRejectsUnknownSecureLayer 未知 SecureLayer 必须
// 在进入握手前报错——修复点：此前落入 default 空分支，静默得到明文连接。
func TestDoNegotiationContextRejectsUnknownSecureLayer(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := NewNegotiationConfig()
	cfg.SecureLayer = "bogus-layer"
	_, err := DoNegotiationContext(context.Background(), cfg, c1, nil)
	if err == nil {
		t.Fatal("expected unknown-secure-layer error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown secure layer") {
		t.Fatalf("error should name the unknown layer, got: %v", err)
	}
}
