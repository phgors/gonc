# 04 — RelayDialer 通用缝

**What to build:** 中继抽象为通用 `RelayDialer`/`RelayPacketConn` 接口（命名不带 SOCKS5 字样，为 TURN/ICE 预留），库经此接口消费中继；SOCKS5 实现移到 gonc 侧作为适配器注入。假中继测试钉住缝的契约。

**Blocked by:** 02 — 门面 tracer 弹（与 03 并行）.

**Status:** ready-for-agent

- [ ] `RelayDialer` 接口定义在库内，库代码不出现 SOCKS5 概念
- [ ] 假中继（内存实现）注入后穿透失败回退路径可用并有测试
- [ ] SOCKS5 中继客户端留在 gonc 侧，经适配器注入
