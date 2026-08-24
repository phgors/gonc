# 03 · easyp2p 导出面收窄 + 回环信令 adapter 转正为测试面

Status: done
Blocked by: 02

## 问题

- ~49 个导出符号中 34 个零外部调用（规划器 API、双执行器、STUN 查询、错误契约、三朝代命名 Auto_P2P_*/Do_autoP2PEx2/MQTT_*）——standalone 库时代残留。
- apps 侧 dialP2P（会合→中继→穿透→协商）零测试；信令 seam 已有双 adapter（真 MQTT + 内存回环），回环 hub 导出但 apps 测试从未使用。

## 方案（已裁定）

- 只做未导出化（34 符号转小写 + in-package 测试同步），三朝代命名不改。
- apps 实际消费集（~15）+ 回环 hub 保持导出；`SessionSettingsFromContext`（apps 测试用）保持导出。
- 验收兑现点：用回环 adapter 写 apps 侧 dialP2P 链路进程内特征化测试（真 socket 127.0.0.1 打洞，包内已有先例）。

## 验收

- [x] 零外部调用导出符号清零（31 符号未导出化：规划器 API、双执行器、STUN 查询、错误契约、Cap*/EXMODE 常量、MQTT 会话构造器；外部消费面恰为 18 符号 keep-set）
- [x] dialP2P 链路特征化测试绿（p2p_loopback_characterization_test.go：回环 hub + 本地假 STUN，穿透→协商全链路，角色互补断言）
- [x] go build / go test 全绿（318 passed）

## Comments

- 2026-08-24 特征化测试覆盖 dialP2P 的穿透→协商核心（Easy_P2P_MPWithOptions + p2pSecureNegotiation，即 dialP2P 的会合后链路）；会合三件（MqttWait/MqttHello/信令交换）的确定性测试在 easyp2p 包内已有（signaling_loopback_test），apps 侧会合包装直连 easyp2p 导出函数、无注入 seam，不在本票造 seam。
- 2026-08-24 收窄连带：MQTTSignalSession 双层构造器同名冲突，settings 包装层改名 newMQTTSignalSessionFromSettings。
