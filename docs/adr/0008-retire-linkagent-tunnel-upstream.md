---
status: accepted
---

# linkagent 隧道上游代理退役（含 DNS UDP→TCP 旁路）

链路隧道的出口端（linkagent）长过一层"隧道上游代理"能力（`AppMuxConfig.LinkAgentUpstreamConfig`）：出口流量不直连目标，而是经一个已有的 SOCKS5/HTTP 代理级联出去（仅 TCP CONNECT）；配套 `LinkAgentDNSForward` 在上游无 UDP 能力时把 53 端口查询改走 TCP DNS 旁路、其余 UDP 拒绝。定位收敛裁决：移除——两个结构化字段全库唯一的赋值点在特征化测试里，`newMuxLinkAgentConfig` 归零返回、`configureP2PAppMode` 不填、CLI 无旗标、link 配置参数无对应键，生产路径恒为零值，`Socks5uConfig.TunnelUpstreamConfig`/`DNSForwardAddr` 由此恒空，socks5u 的上游分支（TCP CONNECT 代发、`handleRemoteUDPViaUpstream`、`forwardDNSOverTCP`）整体不可达；出口直连目标（ACL 解析裁决随行）是链路隧道的既定形态。独立 SOCKS5 服务器的 `--upstream`（`:s5s` 的 `UpstreamClient`）是另一个活功能，不在本裁决范围。仅自用、无外部用户，不留 deprecation 窗口。

## Considered Options

- 维持现状——否决：约 350 行不可达分支（上游 TCP 代发、上游 UDP 中继、DNS UDP→TCP 旁路）只被直接构造 `AppMuxConfig` 的测试触达；`docs/architecture.md`「上游与 DNS」条目描述的是不可达行为。
- 只删上游、留 DNS 旁路——否决：DNS 旁路只存在于 `handleRemoteUDPViaUpstream` 内部，其触发条件"上游无 UDP"随上游消亡，独立保留无意义。

## Consequences

- 链路隧道（`--link`/`--linkagent`）行为不变：出口直连目标，UDP ASSOCIATE 走普通 UDP 中继，ACL 不变。
- `:s5s` 的 `--upstream` 上游链（独立 SOCKS5 服务端）不受影响；`CreateSocks5UDPClient` 仍有 P2P 中继调用方。
- 执行移除时连带：`AppMuxConfig` 两字段、`Socks5uConfig` 两字段、`startRemoteStreamAcceptLoop` 签名收窄、`handleRemoteUDPViaUpstream`/`forwardDNSOverTCP` 整删、`handleRemoteTCPConnect` 上游分支删除、`TestMuxTunnel_DNSHijackWhenUpstreamLacksUDP`/`TestForwardDNSOverTCPFramesResponse` 与专属助手 `startTCPDNSServer` 删除、`docs/architecture.md`「上游与 DNS」条目删除。
- 若将来真需要出口级联（出口侧出网受限场景），按 git 历史找回或基于 `:s5s` 的上游链重新设计。
