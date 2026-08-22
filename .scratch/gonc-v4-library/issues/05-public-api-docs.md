# 05 — 公共 API 审视与接入示例

**What to build:** 对 `pkg/*` 全部导出符号做一次审视：导出面宁小勿大（内部互用的符号降为小写、确需跨包的保留导出）；按仓库注释纪律补全 godoc（每个导出 type/func/method `// IdentName 说明…`，复杂流程三线头）；把 `docs/v4-library.md` §5 的 xmlinker 接入示例落成可编译的最小示例（建议 `examples/xmlinker-minimal/` 或 `_examples` 目录：打洞→协商(kcp-under-tls)→mux(yamux)→socks5 原语挂流，两端 loopback 跑通即验收）。此工单产出 pkg 公共 API 的最终承诺面。

**Blocked by:** 02, 03, 04

**Status:** done

## 导出面审视清单（降级/保留）

- **acl**：v3 存量面整包保留（AddRule/Insert/Match/ShouldDenyOutbound/ShouldDenyOutboundAddress 等为库消费者的规则构造面）；无降级。
- **easyp2p**：v3 存量面保留（打洞主入口 Do_autoP2P*/Easy_P2P* 族、规划器、LAN 发现、MQTT 信令、LoopbackSignalHub——xmlinker 的接入面）；补 LANDiscoverResult godoc；删除两个死类型（mqttSignalRecvPayload/mqttSignalWaiter）。
- **mux**（新面，宁小勿大）：LocalAddrString/RemoteAddrString 降级为未导出（仅内部使用）；保留 Session/Stream/Listener/Config 与 IsClosed/NumStreams（观测原语）。
- **netx**：v3 存量面保留；新增 IsExpectedNetClose/BidirectionalCopy（全仓单一来源）。
- **secure**：v3 存量面保留；新面 = 三个旋钮（LayerOrder/DeriveAlgorithm/CipherSuites）+ LayerOrderKCPUnderTLS/DeriveRSAPrivateKey/GenerateRSAPSKCertificate/VerifyPeerCertificateByPSKWithAlgorithm/ModernCipherSuiteIDs；默认值常量补逐条 godoc。
- **socks5**（新面，宁小勿大）：BuildNTConfigFromPCConfig/IsSecureNegotiationNeeded 降级（仅包内使用）；SendSocks5RequestHeader/ReadSocks5Response 导出（客户端编解码原语，接入示例即用）；handler/编解码/pp/链式上游族保留导出。

- [x] pkg 导出面审视清单（降级/保留逐包列出，见上）
- [x] godoc 全量补齐（golangci-lint run ./pkg/... 零告警：新增 .golangci.yml 基线——SA1019 弃用族与尽力而为 errcheck 显式豁免并注明理由；顺手清掉 v3 遗留 staticcheck/unused/ineffassign 全部实体问题）
- [x] 接入示例可编译、两端 loopback 跑通（examples/xmlinker-minimal：LoopbackSignalHub 打洞 udp4 → kcp-under-tls → yamux → ServeProxyOnTunnel/HandleSocks5ClientOnStream 挂流 CONNECT 回环，守护测试 6.5s 通过）
