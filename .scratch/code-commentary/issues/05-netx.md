# 05 — internal/netx 注释

**What to build:** 传输底座：UDPSession.go（导出 22 个仅 5 个有 godoc）、UDPConn.go、race_conn.go、framedconn.go、bufconn.go、contextio.go、wrapconn.go、control_unix.go / control_windows.go。UDPSession 生命周期与 race_conn 竞速所有权按 L3 三行头。

**Blocked by:** 无（按序实施）

**Status:** ready-for-agent

- [ ] 导出标识符 godoc 补齐（重点 UDPSession.go / UDPConn.go）
- [ ] 会话生命周期与竞速连接 L3 三行头
- [ ] go build ./... + go test ./... 全绿

## Comments
