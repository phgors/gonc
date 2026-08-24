package secure

import (
	"fmt"
)

// NegotiationIntent 安全协商意图：调用方声明传输形态（是否 UDP、是否叠
// KCP）、加密诉求（是否 TLS 族、TCP 侧 TLS 层名）与密钥材料（无 / PSK /
// ECDHE），由 ApplyTo 翻译为 NegotiationConfig 的套件决策字段——
// (是否 UDP × 是否 TLS × 密钥形态) 到 SecureLayer/KCP 旋钮的唯一一份矩阵。
// 旋钮、证书、SNI、标签等接线形状因调用点而异，仍由调用点自理。
type NegotiationIntent struct {
	IsClient bool   // 本端是否为客户端角色
	IsUDP    bool   // 传输是否 UDP（TLS 族选 dtls、ss 选 dss）
	UseTLS   bool   // 是否 TLS 族（UDP→dtls；TCP→TLSLayer 指定的 tls 族层）
	KCP      bool   // UDP 承载时是否叠 KCP 会话
	TLSLayer string // TCP 侧 TLS 层名：tls/tls10…tls13（空按 "tls"）
	KeyType  string // ""（无密钥层）/ "PSK" / "ECDHE"
	Key      string // 密钥材料（语义由 KeyType 决定）
}

// ApplyTo 在既有协商配置上落地套件决策，覆盖 SecureLayer / KcpWithUDP /
// KcpEncryption / Key / KeyType / IsClient 六个字段。
//
// 不变量: PSK 形态在 UDP+KCP 下走 KCP 自带加密（PBKDF2 派生）而非 dss；
//
//	ECDHE 形态 UDP 恒选 dss（密钥由信令交换派生）；UseTLS 优先于密钥层，
//	此时不启用 KcpEncryption（加密由 TLS 族承担）。
func (it NegotiationIntent) ApplyTo(cfg *NegotiationConfig) error {
	switch it.KeyType {
	case "", "PSK", "ECDHE":
	default:
		return fmt.Errorf("unknown key type: %s", it.KeyType)
	}
	if it.KeyType != "" && it.Key == "" {
		return fmt.Errorf("key type %s requires key material", it.KeyType)
	}
	tlsLayer := it.TLSLayer
	if tlsLayer == "" {
		tlsLayer = "tls"
	}
	if it.UseTLS && !isTLSFamilyLayer(tlsLayer) {
		return fmt.Errorf("TLS intent requires a tls-family layer name, got: %s", it.TLSLayer)
	}

	cfg.IsClient = it.IsClient
	cfg.Key = it.Key
	cfg.KeyType = it.KeyType
	cfg.KcpEncryption = false
	cfg.KcpWithUDP = it.IsUDP && it.KCP

	switch {
	case it.UseTLS:
		if it.IsUDP {
			cfg.SecureLayer = "dtls"
		} else {
			cfg.SecureLayer = tlsLayer
		}
	case it.KeyType != "" && it.IsUDP:
		if it.KCP && it.KeyType == "PSK" {
			cfg.SecureLayer = "" // KCP 自带 AES 加密，不再叠 dss
			cfg.KcpEncryption = true
		} else {
			cfg.SecureLayer = "dss"
		}
	case it.KeyType != "":
		cfg.SecureLayer = "ss"
	default:
		cfg.SecureLayer = ""
	}
	return nil
}

// isTLSFamilyLayer 校验 TLS 族层名（tls 及钉版本的 tls10…tls13）。
func isTLSFamilyLayer(layer string) bool {
	switch layer {
	case "tls", "tls10", "tls11", "tls12", "tls13":
		return true
	}
	return false
}

// isValidSecureLayer 校验安全层名全集（tls 族 / dtls / ss / dss / 空=明文）。
// DoNegotiationContext 据此拒绝未知层名——拼错的层名必须报错，而不是
// 静默落入明文。
func isValidSecureLayer(layer string) bool {
	return layer == "" || layer == "dtls" || layer == "ss" || layer == "dss" || isTLSFamilyLayer(layer)
}
