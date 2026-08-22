# 09 — cobra 收缩：旧入口退役

**What to build:** 删除旧 flag 入口与 netcat 参数重排层（为 `host port -l` 语法服务的补丁机制）；发布说明定稿新旧命令映射表，用户脚本可按表一次性迁移。

**Blocked by:** 08 — cobra：socks5 与 nat-check 子命令

**Status:** ready-for-agent

- [ ] 旧入口与参数重排代码删除，只剩 cobra 命令树
- [ ] 帮助输出即完整说明书，无死旗标
- [ ] 新旧命令映射表落入发布说明文档
- [ ] 全量测试绿
