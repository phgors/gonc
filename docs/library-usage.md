# 作为库使用（v4）

自 v4 起 gonc 是可被外部 module 引用的 P2P/代理基础库：能力包在 `pkg/*`，
CLI 与编排参考实现留在 `internal/*`。分层决策见
[ADR-0006](adr/0006-v4-library-layout.md)，调研全文见
[v4 库化调研](v4-library.md)。

## 引入

```text
require github.com/threatexpert/gonc/v4 v4.0.0
```

起步阶段可用本地 replace（`go.mod`）：

```text
replace github.com/threatexpert/gonc/v4 => ../gonc
```

## 公共层一览

| 包 | 能力 |
|---|---|
| `pkg/easyp2p` | 信令接缝（MQTT 参考实现 + 内存回环）、STUN/NAT 探测、打洞规划与执行、多候选竞速、LAN 发现 |
| `pkg/secure` | TLS/DTLS/ss/dss 协商 + KCP 叠加（含 `kcp-under-tls` 反序）、PSK 证书派生（ECDSA / RSA2048）、套件白名单 |
| `pkg/mux` | 引擎无关多路复用会话（smux/yamux）与 `net.Listener` 适配 |
| `pkg/socks5` | SOCKS5 编解码、三命令 handler（直连/隧道两种挂法）、UDP 中继帧、PROXY protocol 剥离、链式上游 client 族 |
| `pkg/netx` | 传输底座：UDPSession、BoundUDPConn、RaceConn、FramedConn、双向桥接等 |
| `pkg/acl` | deny/allow 规则解析与出入站裁决 |

依赖方向不变式：`pkg` 禁止 import `internal`；`netx`/`acl` 仅标准库。
仓库根 `deps_invariants_test.go` 守护这两条边界。

## 最小链路

可运行的最小示例在仓库 `examples/xmlinker-minimal/`（单进程双端点回环，
守护测试随 `go test ./...` 运行）：

```go
// 1) 信令：LoopbackSignalHub 为确定性内存参考实现；生产可换 MQTTSignalSession
//    或按 SignalingSession 接缝自研
hub := easyp2p.NewLoopbackSignalHub()

// 2) 打洞：内部完成 STUN 判型→加密地址交换(ECDHE)→规划器→穿透执行器
connInfo, err := easyp2p.Easy_P2P_MPWithOptions(ctx, "udp4", sessionKey,
    easyp2p.EasyP2PMPOptions{Signal: signal})

// 3) 加密协商：UDP 路径可配 kcp-under-tls（KCP 在底、TLS 在上，v4 新增）
ncfg := secure.NewNegotiationConfig()
ncfg.SecureLayer = "tls12"
ncfg.KcpWithUDP = true
ncfg.LayerOrder = secure.LayerOrderKCPUnderTLS
nconn, err := secure.DoNegotiationContext(ctx, ncfg, connInfo.Conns[0], nil)

// 4) 多路复用：显式选引擎（默认 smux，ADR-0004）
sess, err := mux.NewSession(nconn, mux.Config{Engine: mux.EngineYamux})

// 5) 数据面：客户端侧首字节分流入口 / 服务端侧隧道流入口
go socks5.ServeProxyOnTunnel(&socks5.Socks5uConfig{...}, appConn, keyingMaterial, stream, nil)
go socks5.HandleSocks5ClientOnStream(&socks5.Socks5uConfig{...}, stream)
```

安全层旋钮（默认值保持 v3 行为）：

- `NegotiationConfig.LayerOrder`：空值 = 安全层在下、KCP 在上（v3 默认）；
  `"kcp-under-tls"` = KCP 在底、TLS 在上（要求 UDP + KcpWithUDP + tls 族）。
- `NegotiationConfig.DeriveAlgorithm`：空值/`"ECDSA"` = v3 默认派生；
  `"RSA"` = HMAC-SHA256 确定性派生 RSA 2048（配 `GenerateRSAPSKCertificate`）。
- `NegotiationConfig.CipherSuites`：空值 = 全量套件；非空透传 crypto/tls
  （建议取 `secure.ModernCipherSuiteIDs()`，仅 AES-GCM/ChaCha20）。

## 不在公共面的能力（自建参考 internal/apps）

L;R 握手、端口仲裁（`GlobalPortRegistry`）、DNS UDP→TCP 旁路、
`:mux`/`:s5s` 应用注册表与 CLI 组装属编排层，库消费者按
`internal/apps` 参考实现自建。包级 godoc：`go doc github.com/threatexpert/gonc/v4/pkg/<包名>`。
