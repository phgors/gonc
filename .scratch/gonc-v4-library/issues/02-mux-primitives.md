# 02 — 拆出 pkg/mux 会话原语

**What to build:** 把 `internal/apps/mux.go` 中的多路复用会话原语拆出为公共包 `pkg/mux`：`createMuxSession` 参数化为导出的 `NewSession(conn, Config)`（Config 含 Engine 选择 smux/yamux 与并发流/窗口旋钮）、`muxListener` 适配器导出（把会话侧 accept 流暴露为 `net.Listener`）。apps 的 L;R 握手、模式协商、端口仲裁、link/linkagent 编排全部留在 internal/apps，改为调用 `pkg/mux`。不动默认引擎（CLI 默认仍 smux，ADR-0004）。

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] pkg/mux：NewSession/Config/Engine（smux/yamux）+ Listener 适配器，注释按三线头规范
- [ ] internal/apps 改调 pkg/mux，既有 mux 隧道行为回归（mux_tunnel_characterization_test.go 全绿）
- [ ] yamux 引擎路径有独立单测（OpenStream/并发流≥256）
