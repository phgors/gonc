---
status: accepted
---

# 升级 v4：能力包公共化，gonc 转为基础库

xmlinker（P2P 代理系统）需要以 gonc 为基础库复用打洞/NAT、加密协商、多路复用、隧道
SOCKS5 四层能力，而 ADR-0003 的 internal 全墙使外部 module 根本无法导入。决策：module
升 `github.com/threatexpert/gonc/v4`，分层迁出——`easyp2p/secure/netx/acl` 整包迁
`pkg/`，apps 拆出 `pkg/mux`（会话原语）与 `pkg/socks5`（帧编解码与 handler 原语）；
L;R 握手、端口仲裁（GlobalPortRegistry）、DNS 旁路、link/linkagent 编排与
cli/termout 留 internal 作参考实现。隧道层只导出原语不导编排：编排是最成熟但最耦合
CLI 配置的资产，导出会把 AppNetcatConfig 形态的配置泄漏进公共 API。协议差异（UDP
路径 KCP-底/TLS-上叠加、RSA2048 口令派生、套件白名单）补为 NegotiationConfig 可配置
能力，CLI 默认行为不变；MQTT 信令实现随 easyp2p 公共化，作为 SignalingSession 接缝
的参考实现。后果：`pkg/*` 从此是对外承诺面，符号变更须守版本化纪律（宁小勿大）；
0003 的"实现细节进 internal"收窄为"编排与 CLI 进 internal"；xmlinker 以本地 replace
起步、推 tag 后语义化引用。调研全文见 `docs/v4-library.md`，工单册
`.scratch/gonc-v4-library/`。

**实施结果（2026-08-23）**：按工单册 01–06 落地——module 升 `/v4`，四能力包
git mv 入 `pkg/`，`pkg/mux`/`pkg/socks5` 原语拆出（编排与 `GlobalPortRegistry`/
`globalBindManager`/DNS 旁路留 internal/apps），secure 补 `kcp-under-tls`、
RSA2048 PSK 派生、套件白名单三旋钮（默认行为不变），接入示例
`examples/xmlinker-minimal` 回环跑通；依赖不变式由仓库根
`deps_invariants_test.go` 守护（实测补记：socks5 → secure 边源于链式上游协商）。
