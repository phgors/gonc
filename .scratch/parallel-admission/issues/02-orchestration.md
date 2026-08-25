# 02 编排改写与串行等待退役

Status: ready-for-agent
Blocked by: 01

## 任务

- runP2PSession：WaitRendezvous 分支整体改走接纳器（每交付连接 go HandleConnection）；wait 分支 2s 冷却与 10s 重试消亡；裸 --wait 单发经接纳器（首个接纳即关）；keep-open 循环只剩 hello 侧。
- MqttWaitSession 删除；dialP2P wait 臂删除、收窄为纯呼叫侧；ensureSignalingReady 只余 hello 臂。
- 顺手加固 termout ResetStart 竞争窗口。

## 验收

- 旧 wait 路径测试改经接纳器后全绿；裸 --wait 语义不变（接纳一个即止）。
