# 04 每对端一行进度

Status: ready-for-agent
Blocked by: 02

## 任务

- 进度视图扩展：协商期每活跃对端一行（前缀地址交换前 tid 前 6 字符、之后对端地址），完成/失败收行；聚合计数行保留；显示上限 8 行 + "…and N more"。

## 验收

- 多对端并存时行完整不撕裂（SwitchableWriter 锁保证）。
