# 03 — internal/easyp2p 注释

**What to build:** 打洞核心包：p2p.go（导出 45 个仅 9 个有 godoc，重点补齐，含 P2PAddressInfo / RelayPacketConn 等裸奔大类型）、stun.go、signaling.go、mqtt_signal.go、signaling_loopback.go、p2p_race.go、p2p_strategy.go、p2p_planner.go、settings.go。候选竞速、信令 seam、NAT 检测等复杂流程按 L3 三行头；lan.go 已覆盖良好，只补缺口。

**Blocked by:** 无（按序实施）

**Status:** ready-for-agent

- [ ] 导出标识符 godoc 补齐（重点 p2p.go）
- [ ] 竞速/信令/候选规划复杂函数 L3 三行头
- [ ] go build ./... + go test ./... 全绿

## Comments
