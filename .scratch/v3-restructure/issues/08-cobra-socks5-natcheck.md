# 08 — cobra：socks5 与 nat-check 子命令

**What to build:** `gonc socks5 server`、`gonc socks5 client`、`gonc nat-check` 三个子命令端到端可用：独立 SOCKS5 双形态的全部旗标（鉴权、ACL、UDP/DNS 转发）与 NAT 检测的网卡选择/STUN 列表，行为与旧等价命令一致。

**Blocked by:** 07 — cobra 扩张：p2p 子命令

**Status:** done

- [x] socks5 server/client 与旧独立形态等价命令行为一致（01 特征化测试双跑验证）
  - 双跑：`subcmd_equiv_test.go` 新旧入口配置全字段对比；01 特征化测试全绿护航；审查期实测 SOCKS5 握手/鉴权/CONNECT 与经代理回显均通过
- [x] nat-check 输出与旧 NAT 检测旗标一致（同一 runNATChecker 路径，实测输出逐行一致）
- [x] 三个子命令帮助完整自解释（分组 + 示例，含一致性兜底测试）
- [x] 全量测试绿
