# 06 — gonc 等待侧切换与旧包删除（contract）

**What to build:** gonc 等待侧（裸 `--wait` 与 linkagent 常驻端）改走 `p2p.Listen` 门面：单发 = Accept 一次后宿主 Close；linkagent = 循环 Accept 至 ctx 取消。事件回调接 termout 进度呈现。切换完成后 `internal/easyp2p` 整体删除——两套实现并存是本提案要消灭的东西。

**Blocked by:** 05 — gonc 呼叫侧切换新门面.

**Status:** done

- [x] 等待侧两条形态（单发/常驻）均经 `p2p.Listen`，行为与 ADR 0013 语义一致（无冷却窗口、并发接纳）
- [x] 四事件回调接 termout，进度行呈现与现状等价
- [x] `internal/easyp2p` 删除，无残留 import，全库 `go test ./...` 绿
- [x] `--linkagent-concurrency` 仍接并发上限，默认 16


> 实施备注：internal/easyp2p 已在 02 号票整体并入 p2p/（原路径消亡）；本票完成等待侧门面化后，apps 侧仅剩非 hello 旧对称直拨形态（CLI 可达、无门面对应物）仍用 dialP2PFromSalt/p2pSecureNegotiation 内部件，保留并注释锚定，待该形态退役时一并消亡。接纳器符号（StartWaitAcceptor/WaitAcceptorConfig/WaitAcceptor）退为库内非导出。