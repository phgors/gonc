# 04 · 会合信令 seam 贯通，dialP2P 全链进程内可驱动

Status: todo
Blocked by: 03

## 问题

- 信令 seam（MQTT 生产 + 回环测试双 adapter，非假想）只盖穿透段：会合入口 MqttWaitSession/MQTTHelloSession 在 p2p.go:2333/2486 硬构造 MQTT 会话，回环 hub 够不着 SYN@/ACK@/salt/cs 协议，两入口全库零测试。
- dialP2P（p2p_orchestration.go:303-409）的重试节奏、中继回退排序、错误上报时序、未用中继清理是全库风险最高逻辑，零覆盖；回环特征化测试只能绕道从 p2pSecureNegotiation 半程切入。
- CONTEXT.md 缺「会合」词条（architecture.md 时序图已在用）。

## 方案（已裁定）

- 会合入口加可选 `signal SignalingSession` 参数，镜像 EasyP2PMPOptions.Signal 既有契约：nil 时自建 MQTT 并负责关闭；非 nil 归调用方。协议逻辑仍单源于 easyp2p。
- apps `P2PSessionOptions` 加同名字段贯通到 ensureSignalingReady。
- 回环特征化测试扩为 dialP2P 全链（会合→穿透→协商→中继回退排序）。
- CONTEXT.md 入册「会合（rendezvous）」词条：P2P 会话建立前，等待端与呼叫端经信令互换 salt 与套件意向的先行阶段。Avoid: 握手（那是安全协商的步骤）、等待模式。

## 验收

- [ ] 两会合入口接受注入，nil 路径行为不变（生产 MQTT 不受影响）
- [ ] 回环全链测试落地：dialP2P 经回环 hub 跑通会合→穿透→协商，覆盖重试与未用中继清理
- [ ] cs 套件键写（constructors.go:498）/读校验（p2p_orchestration.go:328）被全链测试钉死
- [ ] CONTEXT.md 词条入册
- [ ] go build / go test 全绿
