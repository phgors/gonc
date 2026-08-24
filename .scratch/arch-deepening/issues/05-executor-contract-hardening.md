# 05 · 穿透执行器契约硬化（第一二步）

Status: ready-for-agent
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

- [ ] 执行器不再改写调用方传入的候选（以测试钉住：传入前后候选相等）
- [ ] AttemptResult 落地，bool 语义变字段
- [ ] 规划器每尝试只问一次
- [ ] easyp2p 包内成对测试不改断言全绿
- [ ] go build / go test 全绿
