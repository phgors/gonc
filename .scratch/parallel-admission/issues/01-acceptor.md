# 01 easyp2p 常驻接纳器 MqttWaitAcceptor

Status: ready-for-agent
Blocked by: （无）

## 任务

新文件 `internal/easyp2p/wait_acceptor.go`：

- 长生命周期 MQTT 信令会话（复用 newMQTTSignalSessionFromSettings）+ 常驻 wait topic 订阅（topic 派生算法复用现 MqttWaitSession 逻辑，不改算法）。
- SYN 收取：tid 提取 → 去重表（TTL）→ 新 tid 且信号量有空位则认领并派生流水线 goroutine；已认领 tid 重发幂等回 ACK；满则丢弃。
- 流水线：回 ACK@tid → salt 派生配对 topic → Easy_P2P_MPWithOptions（共享信令会话）→ 产出连接回调交付。
- 信令断线 backoff 重连；Close() 优雅关停。
- 术语用「接纳器」，三行头中文注释。

## 验收

- 单元/特征化：tid 幂等（ACK 丢失重发只回 ACK 不建双流水线）、超限丢弃、Close 关停。
