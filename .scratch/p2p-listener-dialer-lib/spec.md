---
labels: [ready-for-agent]
---

# Spec: P2P 连接层 listen/dial 门面化并抽取为顶级包 `p2p`

## Problem Statement

P2P 会话的建立逻辑分散在两处：等待侧接纳器与打洞执行器在不可被外部 import 的 `internal/easyp2p`（单文件 77KB 大杂烩），呼叫侧拨号与会合却在 apps 编排层。想复用这套 NAT 穿透能力的外部项目无从下手；gonc 自身也无法以「像 TCP 一样」的直观方式使用它——没有 Listen/Accept/Dial 门面，连接对象不带对端标识，加密协商要宿主自己再包一层。

## Solution

新建顶级包 `p2p/`（`github.com/threatexpert/gonc/v3/p2p`），提供仿 `net` 包的门面：`p2p.Listen(cfg)` 返回常驻 `Listener`，`Accept()` 逐一接纳并返回协商完毕、可直接读写的 `p2p.Conn`（内嵌 `net.Conn`，携带对端标识等元数据）；`p2p.Dial(ctx, ...)` 发起会合与穿透，同样返回就绪连接。派生 id 与密钥经 Options 配置：输入（会话密钥、salt）可覆盖、有默认；派生算法固定并文档化。gonc 全部改走新门面，旧 `internal/easyp2p`、`internal/secure`、`internal/netx` 删除。全部裁决见 `docs/adr/0014-p2p-listener-dialer-library.md`。

## User Stories

1. 作为库使用者，我想 `p2p.Listen` 得到一个 `Listener` 并循环 `Accept()` 接纳对端，这样等待侧代码读起来和 TCP server 一样。
2. 作为库使用者，我想 `p2p.Dial` 一步拿到协商完毕的连接，这样我不需要知道打洞、会合、协商的存在。
3. 作为库使用者，我想连接对象内嵌 `net.Conn` 并能取对端标识（tid）与地址，这样进度展示与日志关联不需要额外通道。
4. 作为库使用者，我想通过 Options 覆盖会话密钥与 salt（默认值齐全），这样零配置可用、特殊场景可调。
5. 作为库使用者，我想注入自定义信令实现（默认 MQTT），这样测试可用回环、特殊部署可换信令。
6. 作为库使用者，我想注入中继拨号器实现（gonc 注入 SOCKS5），这样库不绑死任何中继协议。
7. 作为库使用者，我想订阅可选事件回调（OnListenReady/OnAdmit/OnAdmitDone/OnPeerConnected），这样无需依赖任何 UI 库就能呈现进度。
8. 作为库使用者，我想单发接纳由我自己 Accept 一次后 Close，这样生命周期语义与 `net.Listener` 习惯一致、无隐式魔法。
9. 作为库使用者，我想配置最大并发接纳数（默认 16），这样批量上电场景可控。
10. 作为库使用者，我想读到库的 API 参考与使用指南文档，这样不读源码就能正确集成。
11. 作为 gonc 维护者，我想 gonc 编排层全部改走新门面，这样等待侧/呼叫侧只剩一套实现。
12. 作为 gonc 维护者，我想旧 easyp2p/secure/netx 整体消亡，这样仓库不再有两套并存的 P2P 实现。
13. 作为 gonc 维护者，我想现有 CLI 旗标与用户可见行为不变，这样升级对用户透明。
14. 作为 gonc 维护者，我想进度呈现迁移到事件回调 + termout 接线，这样显示逻辑留在 apps 层。
15. 作为 gonc 维护者，我想协商套件配置（TLS/DTLS/KCP 等）经库 Options 透出，这样 NegotiationCfg 的能力不缩水。
16. 作为未来贡献者，我想中继缝是通用 `RelayDialer`，这样将来加 TURN/ICE 实现不动门面。

## Implementation Decisions

- 门面：`p2p.Listen` / `p2p.Dial`，`Listener.Accept()` 阻塞返回 `p2p.Conn`；ADR 0014。
- `p2p.Conn` 内嵌 `net.Conn`，携带 tid 等元数据（tid 从接纳器去重缓存下沉进连接对象）。
- 安全协商（原 `internal/secure`）与 `internal/netx` 整体迁入 `p2p/`；`Accept`/`Dial` 返回前完成协商。
- `termout` 永不进库；四个可选事件回调钉死：OnListenReady、OnAdmit、OnAdmitDone、OnPeerConnected（nil 不触发）。
- 中继：通用 `RelayDialer`/`RelayPacketConn` 接口注入，SOCKS5 实现留 gonc 侧；命名不带协议字样。
- 信令：自带 MQTT 默认实现（多 broker），`NewSignal` 式工厂缝保留。
- Options：会话密钥、salt、并发接纳上限（默认 16）、协商套件、事件回调、信令工厂、中继拨号器；派生算法固定并文档化。
- 不要求与旧 easyp2p 线上互连；KDF 域分隔符与载荷格式可清理，但须文档写明且同库两侧测试自洽。
- 单发接纳：宿主 Accept 一次后自行 Close，库不自动关闭。
- 物理形态：repo 内顶级包；出现第二消费者时整体平移升独立 module（ADR 0014 记录触发条件）。
- 交付文档：库开发文档（API 参考 + 使用指南，含 Options 默认值表、事件时序、错误语义）为正式交付物。

## Testing Decisions

- 唯一新增测试缝：`p2p.Listen`/`p2p.Dial` 门面本身；信令经 `NewSignal` 注入回环实现（沿用 `signaling_loopback.go` 既有缝）。
- 黑盒外部行为测试：Listen 侧 Accept、Dial 侧拨通、双向读写回显；并发接纳压测沿用 ADR 0013 的 8 对端形态抬到新门面。
- 优先参照既有测试：接纳器回环五用例、KeepOpen 常驻接纳器测试、全链 p2p 会话测试。
- 不测内部实现细节；同库新旧两侧自洽（互拨互纳）必须被测试钉住。

## Out of Scope

- ICE/TURN 的库内实现（只预留 `RelayDialer` 缝）。
- 独立 Go module 与版本发布。
- 与旧 easyp2p 的线上互连兼容。
- SOCKS5 隧道应用（linkagent）语义变更——仅换门面下的实现底座。
- KDF 可注入化（只覆盖输入，不开放自定义派生函数）。

## Further Notes

- 决策全录：`docs/adr/0014-p2p-listener-dialer-library.md`；术语见 `CONTEXT.md`（监听/拨号、中继拨号器）。
- 本 spec 与后续 ticket 均在分支 `p2p-listener-dialer-lib` 上进行，不回流 `v3-restructure`。
