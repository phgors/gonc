# 08 — cobra：socks5 与 nat-check 子命令

**What to build:** `gonc socks5 server`、`gonc socks5 client`、`gonc nat-check` 三个子命令端到端可用：独立 SOCKS5 双形态的全部旗标（鉴权、ACL、UDP/DNS 转发）与 NAT 检测的网卡选择/STUN 列表，行为与旧等价命令一致。

**Blocked by:** 07 — cobra 扩张：p2p 子命令

**Status:** ready-for-agent

- [ ] socks5 server/client 与旧独立形态等价命令行为一致（01 特征化测试双跑验证）
- [ ] nat-check 输出与旧 NAT 检测旗标一致
- [ ] 三个子命令帮助完整自解释
- [ ] 全量测试绿
