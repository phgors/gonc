---
status: accepted
---

# CLI 迁移 cobra，放弃 netcat 风格语法

CLI 从 stdlib `flag` + `reorderNetcatArgs` 参数重排（为兼容 `host port -l` 语法的补丁层）迁移到 spf13/cobra 子命令结构：顶层为 `p2p`（含链路隧道旗标）、`socks5 server|client`、`nat-check`。不做旧语法兼容层，netcat 风格一次性废弃，发布说明提供新旧命令映射表。理由：兼容层是重构后的负资产；`reorderNetcatArgs` 对所有入口（包括曾经的嵌入层）都是税。
