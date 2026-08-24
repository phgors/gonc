# 05 · 穿透执行器契约硬化（第一二步）

Status: done
Blocked by: 04

## 问题

- TCP 执行器就地改写输入 p2pInfo（端口 +100 写回四个地址字段，p2p.go:1882-1892）——共享候选被静默污染。
- UDP 执行器第二返回值 bool（relayMode）语义靠主循环锁存代码反推（p2p.go:997-999）。
- 主循环每失败尝试问规划器两次（decision 一次、Stop 一次）。

## 方案（已裁定）

- 第一步：执行器入口对候选深拷贝，+100 改写在副本上（行为零变化，污染 bug 类消失）。
- 第二步：AttemptResult{Conn, RelayUsed, Err} 结构体替代 bool 返回；主循环一问一答（pacing 归 AttemptPlan 或收进结果）。
- 第三步（relay 所有权单点 + BoundUDPConn 协议内化）**不在本票**：做完二后单独评估，可能落「不做」ADR。

## 验收

- [x] 执行器不再改写调用方传入的候选（p2p_executor_freeze_test：clone 深拷贝语义 + 成对穿透前后候选逐字段不变）
- [x] AttemptResult 落地（attemptResult{Conn, RelayUsed, Err}，双执行器统一返回形态，bool 语义变字段；connInfo.RelayUsed 改由成功尝试自报——多路成功时回查最后候选的误报一并消除）
- [x] 规划器每尝试只问一次（失败后一次问答拿下一决策；1s 节奏归 AttemptPlan.RetryDelay，主循环不再硬编码）
- [x] easyp2p 包内成对测试不改断言全绿（runTCPTraversal/runUDPTraversal 适配器随签名更新，断言本体未动）
- [x] go build / go test 全绿（326 passed）

## Comments

- 2026-08-24 第三步已评估并落 ADR 0011「不做」：relay 所有权经查证本就单点（keepOpen 护栏 + easyp2p 零关闭点，失实的 RelayConn godoc 已修正）；BoundUDPConn 重建协议内化为单消费者假想 seam，不划算。重启触发条件（第二消费者 / keep-open+relay 遗留治理）记录在 ADR。
- 2026-08-24 冻结测试的成对穿透走同网路由（不触发 +100 改写分支）；+100 副本语义由 clone 深拷贝测试 + 入口 clone 结构性保证。
