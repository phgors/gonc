# 05 测试与收尾

Status: ready-for-agent
Blocked by: 01,02,03,04

## 任务

- 并发压测：loopback 信令 harness + N=8 假 L 同窗接入，断言全部建立（不精确断言耗时）。
- 上限语义：cap=2 + N=4 前 2 并行接纳、后 2 经重发捡起。
- 旧 L 兼容：老 SYN 形态（无控制段）仍被接纳。
- docs/architecture.md 增量补写（不覆盖未提交改动）。
- 全库回归（416 基线）。
