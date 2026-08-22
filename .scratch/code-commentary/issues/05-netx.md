# 05 — internal/netx 注释

**What to build:** 传输底座：UDPSession.go（导出 22 个仅 5 个有 godoc）、UDPConn.go、race_conn.go、framedconn.go、bufconn.go、contextio.go、wrapconn.go、control_unix.go / control_windows.go。UDPSession 生命周期与 race_conn 竞速所有权按 L3 三行头。

**Blocked by:** 无（按序实施）

**Status:** done

- [x] 导出标识符 godoc 补齐（重点 UDPSession.go / UDPConn.go）
- [x] 会话生命周期与竞速连接 L3 三线头
- [x] go build ./... + go test ./... 全绿

## Comments

UDPSession.go：一洞多会话三件套（RefPacket 引用计数已有注释；UDPSessionConn/UDPSessionDialer/UDPSessionListener 补类型与字段注释，LocalAddr 的 Zone 推导与 DialUDP 探测本地 IP 的英文注释翻译归一）。UDPConn.go：BoundUDPConn（包过滤/空闲超时/重建自救语义）、PacketConnWrapper、NameUDPAddr 补全，IsConnRefused 导出补 godoc。race_conn.go 补 TCP/UDP 双策略与 RaceConn 读写语义（群发→单发）。framedconn.go 补帧层与优雅关闭设计注释；contextio.go 英文 godoc 翻译；control_unix/windows 补 socket 选项说明（跨平台差异点明）。bufconn.go 小缺口修补。
