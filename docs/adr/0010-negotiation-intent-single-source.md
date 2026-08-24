---
status: accepted
---

# 安全协商套件决策单一来源（NegotiationIntent）

「(是否 UDP × 是否 TLS × 密钥形态) → SecureLayer/KcpWithUDP/KcpEncryption」的套件决策矩阵在 apps 抄过四份：`preinitNegotiationConfig`（nc 管线）、`BuildNTConfigFromPCConfig`（代理客户端）、`p2pSecureNegotiation`（P2P 协商，还会把构造期产出再覆盖一遍）、mux 的 link-tls 直填。字符串层名（tls/tls10…tls13/dtls/ss/dss）无中心定义，`DoNegotiationContext` 对未知层名落入 default 空分支——拼错层名静默得到**明文连接**，在加密工具里是最坏错误模式。

现予收拢：矩阵唯一一份沉进 secure 侧 `NegotiationIntent.ApplyTo`（intent.go）——调用方声明意图（是否 UDP/KCP/TLS、TCP 侧 TLS 层名、密钥形态无/PSK/ECDHE），ApplyTo 落地到 NegotiationConfig 的六个套件字段；证书/SNI/标签/旋钮接线因调用点形状各异，仍留在调用点。四处调用点改为组装意图。连带：`DoNegotiationContext` 入口校验未知层名直接报错；`DoNegotiation` 便捷入口退役（四个调用方全部改走 Context 形态）；`NegotiatedConn.MQTTHelloCtrlPayload/AppPayload` 两个 write-only 透传字段删除（全库无读取方，会合残留物）。

## Considered Options

- 深模块安家 apps 侧——否决：SecureLayer 字符串枚举与 NegotiationConfig 归 secure 所有，矩阵离开配置类型的定义地就仍是两处知识。
- 构造全新配置（fresh-constructor）而非 ApplyTo 原地落地——否决：P2P 路径必须保留每会话旋钮（-udp-size 等）与构造期证书快照，fresh 构造会丢快照或逼调用方重新接线。
- 统一时顺带归一 tls vs tls13、P2P 的 KCP 强制——否决：行为保持优先，各路径现产出逐分支钉死在 `intent_test.go` 表里；差异以调用点意图表达（P2P 的 tls 钉 tls13、ss/tls 在 UDP 上恒 KCP），不进矩阵。

## Consequences

- 加新套件或调矩阵只有一处改：`ApplyTo` + 表测试；四调用点只动意图组装。
- 行为保持验证：`TestNegotiationIntentApplyTo` 表按四调用点现产出逐格钉死；apps 特征化测试与构造器测试不改断言全绿。
- p2pSecureNegotiation 的 plain 分支原 tls→dtls/ss→dss 重映射为双重死代码（preinit 的 UDP 分支本就产出 dtls/dss），随矩阵收拢消亡——plain 意图直接从构造期快照的套件字段派生。
- 未知层名从「静默明文」变为立即报错；若未来需要新层名，先扩 `isValidSecureLayer`/`isTLSFamilyLayer` 白名单。
- CONTEXT.md「安全协商」词条已覆盖意图概念，不另立新词。
