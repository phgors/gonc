# 07 · 死面清扫收尾

Status: done
Blocked by: 06

## 问题

一批 deletion-test 全过的假想 seam 与死分支分散各包（DoNegotiation 合入口已随 01 搭车完成）。

## 清单

- 保留 `MuxSessionConfig`（复核修正：已成长为 handleMuxSession/setupLinkRuntimeConfig/runLinkListener/runLinkSessionWithHandshake 四函数共用的会话句柄，删除会让复杂度在每个签名复现——deletion test 不通过）
- 未导出化 `ChanError` → `chanError`（复核修正：streamCopy 包内在用，非死代码）
- 删 `BufferedConn.CloseWrite / DiscardAndUnwrap + prefixConn`（bufconn.go）——零调用 ✓
- 删 `FramedTCP` 分支 + `IsFramed`（negotiation.go）——生产永不置位 ✓（KCP 路径的 FramedConn/DisableGracefulClose 保留）
- 未导出化：netx（RefPacket、UDPSessionConn）、acl（Action* 常量）、secure（generateECDSACACertificate、deriveECDSAPrivateKey、derivePSK、verifyPeerCertificateByPSK、newSecureStreamConn、secureStreamConn）✓
- 换 `pkg/errors`（仅 UDPSession_test.go 在用）→ 标准库 fmt.Errorf/%w，go.mod 降为间接依赖 ✓
- 修 stun_test 真公网「测试」（TestStunOne/TestStunN/TestAnalyzeRealSTUNResults）：无外联显式 t.Skipf，消灭永绿假象 ✓

## 验收

- [x] 清单逐项落地，grep 复核零残留
- [x] go build / go test 全绿（327 passed）
