# 03 · 候选代数归家 + 规划器导出面退役

Status: todo
Blocked by: 02

## 问题

- 「候选怎么定」无家文件：PlanSession（p2p_planner.go:31）回调 p2p.go 三处代数（buildBaseP2PCandidates:342 / selectLANProbeCandidate:425 / sortP2PAddressInfos:2557），改一处候选语义弹跳 4 个文件。
- 规划器 7 个导出符号（PlanSession/PlanNextAttempt/SessionPlan/SessionPlanInput/AttemptOutcome/AttemptPlan/AttemptPlanInput）零外部消费者，且引用未导出类型 `*p2PAddressInfo`——外部包根本无法编译调用，godoc 在为不存在的 interface 做广告。
- p2p.go 2637 行「其余一切」文件。
- 随行死面：EasyP2PMPOptions.MultipathEnabled 全库无调用方（仅包内 options 测试）却改变 P2PConnInfo.Conns 基数；RelayUsed/RelayMode 近义对（p2p.go:1028-1039）apps 各读其一。

## 方案（已裁定）

- 候选代数（build/select/sort/角色矩阵/优先级）搬进 p2p_planner.go——概念的家；lan_probe.go 不动。
- 7 个导出符号未导出化（完成上战役票 03 未竟的收窄；包内测试不需要导出）。
- MultipathEnabled 退役、RelayUsed/RelayMode 合一（保 RelayUsed 语义，RelayMode 删除或降为派生）。

## 验收

- [ ] p2p_planner.go 收齐候选代数，p2p.go 不再含候选构建/排序函数
- [ ] 7 符号未导出化，go doc 面与真实消费对齐
- [ ] MultipathEnabled 删除后 Conns 基数行为不变（单连接路径全绿）
- [ ] RelayMode 消失，dialP2P 中继判定单读 RelayUsed
- [ ] go build / go test 全绿
