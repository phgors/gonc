# 03 — internal/easyp2p 注释

**What to build:** 打洞核心包：p2p.go（导出 45 个仅 9 个有 godoc，重点补齐，含 P2PAddressInfo / RelayPacketConn 等裸奔大类型）、stun.go、signaling.go、mqtt_signal.go、signaling_loopback.go、p2p_race.go、p2p_strategy.go、p2p_planner.go、settings.go。候选竞速、信令 seam、NAT 检测等复杂流程按 L3 三行头；lan.go 已覆盖良好，只补缺口。

**Blocked by:** 无（按序实施）

**Status:** done

- [x] 导出标识符 godoc 补齐（重点 p2p.go）
- [x] 竞速/信令/候选规划复杂函数 L3 三线头
- [x] go build ./... + go test ./... 全绿

## Comments

工作量集中在 p2p.go（约 70 处）：P2PAddressInfo/P2PConnInfo/RelayPacketConn/HelloPayload 等裸奔类型补类型与字段注释，Easy_P2P_MPWithOptions（主循环）/Do_autoP2PEx2（地址交换）/Auto_P2P_TCP_NAT_Traversal/Auto_P2P_UDP_NAT_Traversal（双执行器）加 L3 三线头，MQTT_SecureExchangeWithSession 加密交换链路补全；英文存量（EasyP2PMPOptions godoc、STUN 结果处理、TCP 穿透 worker 槽位等）全部翻译归一。stun.go 六个导出函数补 godoc + 英文注释翻译。信令三件套（signaling/mqtt_signal/loopback）补 signalCore.exchange 的 L3 头与 adapter 方法 godoc。p2p_race/p2p_planner/p2p_strategy/settings/lan_probe 为 v3 深化新写、已完备，仅零星补缺；lan.go 翻译 Easy_P2P_LAN 语义块并补两个入口 godoc。
