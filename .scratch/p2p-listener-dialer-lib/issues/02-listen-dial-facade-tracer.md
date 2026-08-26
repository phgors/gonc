# 02 — 门面 tracer 弹：Listen/Dial 端到端

**What to build:** 库的第一条完整路径：`p2p.Listen(cfg)` 返回常驻 `Listener`，`Accept()` 阻塞返回协商完毕、内嵌 `net.Conn` 且携带对端标识（tid）的 `p2p.Conn`；`p2p.Dial(ctx, ...)` 发起会合与穿透返回同型连接。回环信令注入 `NewSignal` 缝，黑盒测试两端写一行回显。打洞执行器、hello 会合、接纳器随之从旧位置收进 `p2p/`。

**Blocked by:** 01 — p2p 基座迁移.

**Status:** ready-for-agent

- [ ] `p2p.Listen`/`p2p.Dial`/`Listener.Accept`/`p2p.Conn`（含 tid 等元数据）可用
- [ ] 黑盒回环测试：Listen 侧 Accept、Dial 侧拨通、双向读写回显（不打进库内部）
- [ ] `Accept`/`Dial` 返回前完成安全协商，连接可直接读写
- [ ] 常驻等待语义（长订阅、按 tid 认领、并发流水线）在新门面下保持
