# 并行接纳：常驻接纳器取代串行等待

Status: in-progress

## 背景

linkagent 常驻端接入协商串行（单循环 dialP2P + 2s 冷却 + 每轮拆建 MQTT），大设备批量同接不可用。grill 会话定案见 `docs/adr/0013-parallel-admission-resident-acceptor.md`。

## 决策摘要

- 常驻接纳器（MqttWaitAcceptor）：长信令订阅 + SYN 按 tid 认领 + 每对端独立流水线
- 串行等待整体退役：MqttWaitSession 删除，裸 `--wait` 经接纳器（首个接纳即关）
- dialP2P 收窄为纯呼叫侧；keep-open 降格为呼叫侧概念
- `--linkagent-concurrency`（默认 16）；超限丢弃靠呼叫端 15s+10s 重试
- `--local` 禁固定端口（ip-only 保留）；每对端一行进度；旧 L 零改动

## 票

- 01 easyp2p 接纳器
- 02 编排改写与串行等待退役（blocked by 01）
- 03 旗标与 --local（半独立）
- 04 每对端进度行（blocked by 02）
- 05 测试与收尾（贯穿）
