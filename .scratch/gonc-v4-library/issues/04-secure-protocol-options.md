# 04 — secure 三项协议能力（可配置，默认不变）

**What to build:** `pkg/secure` 补齐与 xmlinker 需求的三处差异，全部以 NegotiationConfig 新旋钮呈现、默认值保持 v3 行为：① `LayerOrder` 叠加顺序——新增 `kcp-under-tls` 组合：UDP 路径先建 KCP 会话（doKCP 已为 tls 预留 MTU，negotiation.go:707）再在其上做 TLS 握手，与现有 KCP-over-DTLS/dss 并存可选；② `DeriveRSAPrivateKey(psk)`——与 `DeriveECDSAPrivateKey` 同构的 HMAC-SHA256 确定性派生 RSA 2048 私钥 + 自签证书接入 `VerifyPeerCertificateByPSK` 互验（NegotiationConfig 增派生算法选择）；③ `CipherSuites` 白名单旋钮——透传 crypto/tls 限定 AES-GCM/ChaCha20-Poly1305。每项配双端协商测试（loopback 两 goroutine 各执一端）。

**Blocked by:** 01

**Status:** done

- [x] LayerOrder=kcp-under-tls：UDP 打洞连接上 KCP 会话→TLS1.2+ 握手→yamux 载荷回环测试（根级 kcp_under_tls_test.go，ConnStack 顺序断言 kcp 在 tls 之下；NegotiationConfig.LayerOrder 空值默认 v3 行为，非法值显式报错）
- [x] RSA2048 口令派生 + PSK 互验测试（DeriveRSAPrivateKey HMAC-SHA256 计数器流满宽候选保证 |p-q| 与 2048 位模数；GenerateRSAPSKCertificate；DeriveAlgorithm 旋钮选 ECDSA/RSA；同口令互认、异口令拒绝、同口令两次派生一致均有测试）
- [x] CipherSuites 白名单生效测试（协商结果落在允许集内；ModernCipherSuiteIDs 显式 AEAD 枚举——Go 1.25 tls.CipherSuites() 含 ECDHE-CBC 不能直接透传）
- [x] 默认组合回归：v3 行为不变（既有 dtls/dss + KCP 上叠路径测试全绿 + TestDefaultDeriveAlgorithmStaysECDSA）
