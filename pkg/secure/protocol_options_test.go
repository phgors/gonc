package secure

// 工单 04 三项协议能力的回环测试：PSK 派生 RSA 证书互验、TLS 套件
// 白名单、LayerOrder 合法性。上游是本包构造函数；下游是 net.Pipe 两侧
// 各执一端的协商 goroutine；不变量：默认旋钮下行为与 v3 一致，新能力
// 仅在显式配置时生效。

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

// negotiateBothEnds 在 net.Pipe 两侧并行协商，任一端失败即返回错误。
func negotiateBothEnds(t *testing.T, clientCfg, serverCfg *NegotiationConfig) (*NegotiatedConn, *NegotiatedConn, error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})

	type result struct {
		nconn *NegotiatedConn
		err   error
	}
	clientCh := make(chan result, 1)
	serverCh := make(chan result, 1)
	go func() {
		nconn, err := DoNegotiationContext(context.Background(), clientCfg, client, nil)
		clientCh <- result{nconn, err}
	}()
	go func() {
		nconn, err := DoNegotiationContext(context.Background(), serverCfg, server, nil)
		serverCh <- result{nconn, err}
	}()

	cRes := <-clientCh
	sRes := <-serverCh
	if cRes.err != nil {
		return nil, nil, cRes.err
	}
	if sRes.err != nil {
		cRes.nconn.Close()
		return nil, nil, sRes.err
	}
	t.Cleanup(func() {
		cRes.nconn.Close()
		sRes.nconn.Close()
	})
	return cRes.nconn, sRes.nconn, nil
}

// pskMutualAuthConfig 构造 PSK 互验形态的协商配置（派生算法可选 ECDSA/RSA）。
func pskMutualAuthConfig(isClient bool, psk, algorithm string) (*NegotiationConfig, error) {
	cfg := NewNegotiationConfig()
	cfg.IsClient = isClient
	cfg.SecureLayer = "tls12"
	cfg.KeyType = "PSK"
	cfg.Key = psk
	cfg.DeriveAlgorithm = algorithm
	cert, err := GenerateRSAPSKCertificate("loopback.test", psk)
	if err != nil {
		return nil, err
	}
	cfg.Certs = []tls.Certificate{*cert}
	return cfg, nil
}

// mustECDSAPSKConfig 构造 v3 默认形态（ECDSA 派生）的 PSK 互验配置。
func mustECDSAPSKConfig(t *testing.T, isClient bool, psk string) *NegotiationConfig {
	t.Helper()
	cfg := NewNegotiationConfig()
	cfg.IsClient = isClient
	cfg.SecureLayer = "tls12"
	cfg.KeyType = "PSK"
	cfg.Key = psk
	cert, err := GenerateECDSACertificate("loopback.test", psk)
	if err != nil {
		t.Fatalf("GenerateECDSACertificate: %v", err)
	}
	cfg.Certs = []tls.Certificate{*cert}
	return cfg
}

func TestDeriveRSAPrivateKeyDeterministic(t *testing.T) {
	a1, err := DeriveRSAPrivateKey("same-psk")
	if err != nil {
		t.Fatalf("DeriveRSAPrivateKey: %v", err)
	}
	a2, err := DeriveRSAPrivateKey("same-psk")
	if err != nil {
		t.Fatalf("DeriveRSAPrivateKey(again): %v", err)
	}
	if a1.N.Cmp(a2.N) != 0 || a1.D.Cmp(a2.D) != 0 {
		t.Fatal("同口令两次派生得到了不同的 RSA 私钥")
	}
	if a1.N.BitLen() != 2048 {
		t.Fatalf("模数位宽 = %d, want 2048", a1.N.BitLen())
	}
	if err := a1.Validate(); err != nil {
		t.Fatalf("派生私钥未通过 rsa.Validate: %v", err)
	}

	b, err := DeriveRSAPrivateKey("other-psk")
	if err != nil {
		t.Fatalf("DeriveRSAPrivateKey(other): %v", err)
	}
	if a1.N.Cmp(b.N) == 0 {
		t.Fatal("异口令派生出相同模数")
	}
}

func TestRSAPSKMutualAuthSameKeySucceeds(t *testing.T) {
	clientCfg, err := pskMutualAuthConfig(true, "shared-secret", "RSA")
	if err != nil {
		t.Fatalf("client cfg: %v", err)
	}
	serverCfg, err := pskMutualAuthConfig(false, "shared-secret", "RSA")
	if err != nil {
		t.Fatalf("server cfg: %v", err)
	}

	cconn, sconn, err := negotiateBothEnds(t, clientCfg, serverCfg)
	if err != nil {
		t.Fatalf("同口令 RSA 派生互验失败: %v", err)
	}

	payload := []byte("rsa-psk-mutual-auth-roundtrip")
	go func() {
		_, _ = cconn.Write(payload)
	}()
	buf := make([]byte, len(payload))
	_ = sconn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(sconn, buf); err != nil {
		t.Fatalf("读取回环载荷失败: %v", err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatalf("载荷 = %q, want %q", string(buf), string(payload))
	}
}

func TestRSAPSKMutualAuthWrongKeyRejected(t *testing.T) {
	clientCfg, err := pskMutualAuthConfig(true, "shared-secret", "RSA")
	if err != nil {
		t.Fatalf("client cfg: %v", err)
	}
	serverCfg, err := pskMutualAuthConfig(false, "different-secret", "RSA")
	if err != nil {
		t.Fatalf("server cfg: %v", err)
	}

	if _, _, err := negotiateBothEnds(t, clientCfg, serverCfg); err == nil {
		t.Fatal("异口令 RSA 互验不应成功")
	}
}

func TestDefaultDeriveAlgorithmStaysECDSA(t *testing.T) {
	// 默认（DeriveAlgorithm 为空）必须维持 v3 的 ECDSA 派生互验路径
	if _, _, err := negotiateBothEnds(t,
		mustECDSAPSKConfig(t, true, "psk-x"),
		mustECDSAPSKConfig(t, false, "psk-x")); err != nil {
		t.Fatalf("默认 ECDSA 派生互验回归失败: %v", err)
	}
}

func TestCipherSuitesWhitelist(t *testing.T) {
	onlyAES128GCM := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}

	clientCfg := mustECDSAPSKConfig(t, true, "psk-x")
	clientCfg.CipherSuites = onlyAES128GCM
	serverCfg := mustECDSAPSKConfig(t, false, "psk-x")
	serverCfg.CipherSuites = onlyAES128GCM

	_, sconn, err := negotiateBothEnds(t, clientCfg, serverCfg)
	if err != nil {
		t.Fatalf("套件白名单协商失败: %v", err)
	}

	serverTLS, ok := sconn.TopLayer.(*tls.Conn)
	if !ok {
		t.Fatalf("TopLayer 不是 *tls.Conn: %T", sconn.TopLayer)
	}
	got := serverTLS.ConnectionState().CipherSuite
	if got != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("协商套件 = %x, want 白名单内唯一的 AES-128-GCM", got)
	}
}

func TestModernCipherSuiteIDsOnlyAEAD(t *testing.T) {
	ids := ModernCipherSuiteIDs()
	if len(ids) == 0 {
		t.Fatal("ModernCipherSuiteIDs 为空")
	}
	names := map[uint16]string{}
	for _, cs := range tls.CipherSuites() {
		names[cs.ID] = cs.Name
	}
	allowed := map[uint16]bool{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:   true,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:   true,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: true,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: true,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:  true,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305:    true,
		tls.TLS_AES_128_GCM_SHA256:                  true, // TLS 1.3 套件同为 AEAD
		tls.TLS_AES_256_GCM_SHA384:                  true,
		tls.TLS_CHACHA20_POLY1305_SHA256:            true,
	}
	for _, id := range ids {
		if !allowed[id] {
			t.Fatalf("ModernCipherSuiteIDs 含非 AES-GCM/ChaCha20 套件: %x (%s)", id, names[id])
		}
	}
}

func TestLayerOrderValidation(t *testing.T) {
	cfg := NewNegotiationConfig()
	cfg.LayerOrder = "bogus-order"
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	if _, err := DoNegotiationContext(context.Background(), cfg, client, nil); err == nil {
		t.Fatal("未知 LayerOrder 未被拒绝")
	}
}
