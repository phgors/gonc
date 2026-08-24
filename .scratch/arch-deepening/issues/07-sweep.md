# 07 · 死面清扫收尾

Status: ready-for-agent
Blocked by: 06

## 问题

一批 deletion-test 全过的假想 seam 与死分支分散各包（DoNegotiation 合入口已随 01 搭车完成）。

## 清单

- 删 `MuxSessionConfig`（mux.go:53）——纯打包两参
- 删 `ChanError`（mux.go:59）——导出但字段全未导出
- 删 `BufferedConn.CloseWrite / DiscardAndUnwrap + prefixConn`（bufconn.go）——零调用
- 删 `FramedTCP` 分支 + `IsFramed`（negotiation.go:38/89）——生产永不置位
- 未导出化：netx/secure 零外部消费导出（RefPacket、UDPSessionConn、Action* 常量、cert 族等）
- 换 `pkg/errors`（仅 UDPSession_test.go 在用，上游已归档）→ 标准库
- 修 stun_test.go 三个真公网 STUN「测试」：无网静默 return → 改走包内现成假 STUN 服务器（stun_test.go:19）或显式 skip

## 验收

- [ ] 清单逐项落地，grep 复核零残留
- [ ] go build / go test 全绿
