# 07 — cobra 扩张：p2p 子命令

**What to build:** 引入 cobra 命令框架，新增 `gonc p2p <session-key>` 子命令端到端可用：覆盖现有 P2P 会话全部能力——LAN 发现、加密套件选择、KCP、`-x`/`-x2` 中继回退、broker/STUN 列表、mqtt-wait 会合形态、链路隧道/linkagent 旗标、状态上报——解析结果喂给现有配置结构。此为扩张阶段：旧 flag 入口并存不受影响。

**Blocked by:** 06 — 骨架：v3、cmd/gonc 与 internal/ 墙

**Status:** done

- [x] `gonc p2p <key>` 与旧等价命令行为一致（P2P 回环配对测试 + 解析层测试双跑验证）
  - 解析层双跑：`internal/cli/p2p_equiv_test.go` 新旧入口配置全字段对比 + 派生结构子字段断言；easyp2p 回环配对测试全绿作护航网
- [x] 链路隧道/linkagent 作为 p2p 的旗标可用（--link / --linkagent）
- [x] 旧入口不受影响（扩张阶段承诺）——cli.Execute 首参非子命令原样走旧入口，nc.go 仅新增 RunParsed
- [x] 子命令帮助按旗标用途分组并附示例（会合与发现 / 加密与传输 / 链路隧道 / 状态与输出）
