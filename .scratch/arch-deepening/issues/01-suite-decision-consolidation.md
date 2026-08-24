# 01 · 安全协商套件决策收拢为单一深模块

Status: done

## 问题

(udp × tls × psk) → SecureLayer/KcpWithUDP/KcpEncryption 决策矩阵在 apps 抄了四份：

- `internal/apps/nc.go:941` preinitNegotiationConfig（矩阵 ①）
- `internal/apps/proxyclient.go:228` BuildNTConfigFromPCConfig（矩阵 ②，与 ① 同形）
- `internal/apps/p2p_orchestration.go:414` p2pSecureNegotiation（矩阵 ③，cipherSuite switch，会覆盖 ① 的产出）
- `internal/apps/mux.go:365` link-tls 直填 "tls"

字符串层名无中心定义；`DoNegotiationContext` 未知 SecureLayer 落 default 得明文连接不报错。

## 方案（已裁定）

- 深模块安家 **secure**：新增「意图 → NegotiationConfig」单一构造入口；四处调用点各自翻译成意图。
- 证书/SNI 接线留在调用点（四处形状确实不同，不进深模块）。
- `DoNegotiationContext` 未知 SecureLayer → error。
- 删 `NegotiatedConn.MQTTHelloCtrlPayload/AppPayload`（write-only，全库无读取方）。
- DoNegotiation / DoNegotiationContext 双入口合一（07 清扫项搭车）。
- hello 载荷 `cs=` 协商串是对端协议，不动。
- 落 ADR（加新套件改哪里的未来探路者需要）。

## 验收

- [x] 四处矩阵调用点全部改走单一入口，库内无第二份矩阵
- [x] 未知层名单测：error 而非明文
- [x] 表驱动单测压住意图全组合（intent_test.go，四调用点现产出逐格钉死）
- [x] MQTTHello* 字段删除后全库编译绿
- [x] DoNegotiation 单一入口，旧名退役
- [x] ADR 落盘（0010）+ architecture.md secure 行同步
- [x] go build / go test 全绿（315 passed）

## Comments

- 2026-08-24 grilling 裁定：行为保持优先——各路径现产出不变（tls vs tls13、KCP 强制差异以调用点意图表达，不进矩阵）。
