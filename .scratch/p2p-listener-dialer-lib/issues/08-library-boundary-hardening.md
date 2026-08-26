# 08 — 库边界收紧：termout 出库、密钥材料必填、前缀与日志器归调用方

**What to build:** 评审驱动的库契约收紧（ADR 0014「termout 永不进库」落实）：① `p2p/` 全部源码与测试零 `internal/` 依赖——五处 `termout.NewLog` 换库内 `newTaggedLog`（Lmsgprefix 子日志器，时间戳等行装饰归注入 Logger 的 writer 层），netx 测试一并；② `Options.SessionKey`/`Salt` 必填（缺失即 `ErrMissingSessionKey`/`ErrMissingSalt` 哨兵错误），删 `DefaultSessionKey`/`DefaultSalt` 常量，`MQTTHelloSession`/`waitAcceptor` 去默认 salt 静默回退；③ 硬编码的会合主题前缀 `nat-exchange-wait/` 参数化为 `Options.WaitTopicPrefix`（空串为无前缀，两侧一致才会合），gonc 约定值抬升为 apps 侧常量；④ `Options.LogWriter io.Writer` 换 `Logger *log.Logger`（外部传入；nil 取静默默认 `io.Discard`，默认不依赖 termout）。

**Blocked by:** 07 — 并发压测与库开发文档.

**Status:** done

- [x] `p2p/` 源码与测试零 `internal/` import（grep 钉死）
- [x] SessionKey/Salt 必填哨兵错误 + 默认常量删除（`TestOptionsRequiresSessionKeyAndSalt` 钉住）
- [x] wait 主题前缀参数化并两侧接线（`Options.WaitTopicPrefix` → `MQTTHelloSession` 新参 / `waitAcceptorConfig` 新字段）
- [x] Logger 注入落地（nil → 静默 `io.Discard`；库经其 writer 输出 `[P2P]`/`[MQTT]` 等子系统标签行）
- [x] gonc 侧约定值抬升 apps 常量（`goncRendezvousSalt`/`goncWaitTopicPrefix`），buildFacadeOptions 改传 `Logger`
- [x] docs/p2p-library.md 同步（示例补必填、默认值表重排、派生算法前缀来源、错误语义）+ 全库测试绿

> 实施备注：用户可见输出不变——apps 传 `ncconfig.Logger`（termout 构造、writer 层自带时间戳），库内子系统标签经 Lmsgprefix 追加，行形态与改造前一致；salt 约定值同形，会合主题派生结果不变（同库两侧自洽，ADR 0014 本就不要求旧 easyp2p 互连）。`EasyP2PMPOptions.LogWriter`（低层执行器入口，apps 旧对称直拨形态在用）保持 io.Writer 形态不动。
