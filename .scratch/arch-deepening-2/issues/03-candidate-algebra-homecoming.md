# 03 · 候选代数归家 + 规划器导出面退役

Status: done
Blocked by: 02

## 问题

- 「候选怎么定」无家文件：PlanSession 回调 p2p.go 三处代数，改一处候选语义弹跳 4 个文件。
- 规划器 7 个导出符号零外部消费者，且引用未导出类型 `*p2PAddressInfo`——外部包无法编译调用，godoc 为不存在的 interface 做广告。
- p2p.go 2637 行「其余一切」文件。
- 随行死面：EasyP2PMPOptions.MultipathEnabled 全库无调用方却改变 Conns 基数；RelayUsed/RelayMode 近义对 apps 各读其一。

## 方案（已裁定）

- 候选代数（build/select/sort/角色矩阵/优先级）搬进 p2p_planner.go；lan_probe.go 不动。
- 7 个导出符号未导出化。
- MultipathEnabled 退役、RelayUsed/RelayMode 合一（保 RelayUsed）。

## 验收

- [x] p2p_planner.go 收齐候选代数九符号（lanProbeCandidate/buildBaseP2PCandidates/canonicalLANProbeCandidateKey/selectLANProbeCandidate/compareP2PAddresses/selectRole/getNetworkPriority/getNATTypePriority/sortP2PAddressInfos），p2p.go 不再含候选构建/排序/角色函数（p2p.go −约 290 行）
- [x] 7 符号未导出化（planSession/sessionPlan/sessionPlanInput/planNextAttempt/attemptPlan/attemptPlanInput/attemptOutcome），go doc 面与真实消费对齐（grep 零命中）
- [x] MultipathEnabled 删除：字段、主循环赋值、attemptPlanInput.Multipath、规划器「成功即停」条件与 options/planner 两处测试的 multipath 分支一并退役；Conns 基数行为不变（单连接路径全绿）
- [x] RelayMode 字段删除，dialP2P 状态上报单读 RelayUsed
- [x] go build / go test 全绿（easyp2p 35s 实测 + 全库）

## Comments

- 2026-08-25 extractIP/isSameLAN 留 p2p.go、bothPrivateLAN 留 lan_probe.go：三者是跨模块共享地址工具（执行器 :2071 与 lan_probe 也在用），不属候选代数。
- 2026-08-25 gofmt -l 存量偏差（29 文件，主因中文全角括号注释 `//（` 缺空格 + nc.go:923 glitch）为全库既有状态，本轮零新增、顺带治愈四个 easyp2p 文件（sed 重写后合规）；全库归一属大规模翻搅，留清扫票 06 记因不动。
- 2026-08-25 P2PConnInfo.Conns 注释「普通形态 1 条，多路径多条」随 MultipathEnabled 退役改为「打洞成功的连接」——多路径语义已不存在，注释如实化。
