---
status: accepted
---

# P2P 连接层 listen/dial 门面化并抽取为顶级包 `p2p`

ADR 0013 的常驻接纳器已把等待侧推向监听者语义（按 tid 认领、每对端独立流水线），呼叫侧拨号却散落在 apps 编排层；且 `internal/easyp2p` 不可被外部 import，`p2p.go` 77KB 大杂烩承载信令加密、KDF、打洞执行器与 hello 会合。裁决：新建顶级包 `p2p/`（import 路径 `github.com/threatexpert/gonc/v3/p2p`），以 `p2p.Listen(cfg) (Listener, error)` / `p2p.Dial(ctx, ...)` 为门面，`Listener.Accept()` 阻塞返回内嵌 `net.Conn` 且携带对端标识（tid）等元数据的 `p2p.Conn`——tid 元数据自此从接纳器去重缓存下沉进连接对象。安全协商（原 `internal/secure`）与 `internal/netx` 整体迁入库内，`Dial`/`Accept` 返回可直接使用的连接；`termout`（进度显示）永不进库，库以四个可选事件回调（OnListenReady / OnAdmit / OnAdmitDone / OnPeerConnected）向宿主抛状态。中继以通用 `RelayDialer`/`RelayPacketConn` 接口注入（SOCKS5 实现留 gonc 侧），命名不带协议字样，为将来库内自带 TURN 类实现（ICE 方向）预留同一道缝。信令层自带 MQTT 默认实现并留接口缝。派生 id 与密钥提升为 Options：输入（会话密钥、salt）可覆盖，派生算法固定并文档化。本项目为新项目、无外部消费者，**不要求与旧 easyp2p 线上互连兼容**——KDF 域分隔符与载荷格式可趁机清理，只需新库自身两侧在测试中自洽。生命周期归宿主：`Listen` 永续、单发由宿主 Accept 一次后自管 Close，库不做自动关闭的隐式魔法。旧 `internal/easyp2p` 在 gonc 编排层切换到新门面后整体删除——两套实现并存恰是 ADR 0013 刚清理掉的东西。起步为 repo 内顶级包而非独立 Go module：独立 module 需另立 go.mod 与版本策略，留待出现第二个消费者时平移，届时整个目录原样迁出即可。

## Considered Options

- 独立 Go module 一步到位——否决：近期只有 gonc 一个消费者，先付 go.mod/版本管理成本无收益；顶级包目录平移升 module 的路径畅通，升格时机写死在本 ADR。
- 保留 `StartWaitAcceptor`/`dialP2PFromSalt` 现状命名只做搬家——否决：提案动机就是「像 TCP 一样用」，门面语义不改等于没做。
- `Accept` 返回裸 `net.Conn`——否决：tid → 对端地址的进度呈现是硬需求，元数据必须随连接走。
- 协商留宿主（库产裸 conn + SharedKey）——否决：宿主仍需包一层才可用，listen/dial 体验打折；且协商层留在 apps 侧使 `internal/secure` 依赖线解不开。
- 库内 `Accept` 一次后自动关闭表达单发——否决：`net.Listener` 的习惯语义是宿主管生命周期，隐式自动关闭是魔法；gonc 编排层本有此分派。
- 与旧 easyp2p 保持线上互连兼容——否决：新项目无外部旧端，为过渡期兼容保留旧 KDF/载荷格式会锁死清理机会。
- SOCKS5 客户端进库——否决：库不应知道 SOCKS5；通用 `RelayDialer` 缝下 SOCKS5 与未来 TURN 同为实现。

## Consequences

- `internal/easyp2p`、`internal/secure`、`internal/netx` 迁入 `p2p/` 后原路径消亡，gonc 全部改走新门面；termout 仅存于 apps 层。
- 事件回调集合钉死为四个，宁少勿多——将来加事件是兼容变更，删事件不是。
- KDF 域分隔符等派生细节允许变更，但必须在新库文档中写明并保证同库两侧自洽（测试钉住）。
- 升独立 module 的触发条件：出现第二个消费者；届时 `p2p/` 目录整体平移、补 go.mod。
- 术语「监听/拨号」「中继拨号器」入册 `CONTEXT.md`。
