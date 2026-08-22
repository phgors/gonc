---
status: accepted
---

# 功能范围收缩：只保留 P2P、SOCKS5 与 NAT 检测

2026-08 的彻底重构中，gonc 从"瑞士军刀"收缩为最小内核：**保留** P2P 会话（含 LAN 发现、中继回退）、SOCKS5 全部三种形态（独立服务/客户端、隧道内 SOCKS5、linkagent）、NAT 检测子命令；**删除** 原版 netcat 的 CLI 面（直连 dial/listen/扫描）、`-e` 外部命令执行与 `:service` 远程调用、远程 shell（`:sh`/pty 全家）、透明代理与魔法IP/MagicDNS（`tp.go`/`udp_tproxy.go`，其消费者 Android VPN 已随嵌入层移除）、端口转发（`udp_forward.go`）、KCP 桥（`:br`/`-kcpbr`）、端口轮换（`:pr`/`-port-rotate`）、HTTP 文件共享（`httpfileshare` 整包、`:httpserver`、`-http-download`、`-sendfile`/`-writefile`）、GUI/移动端嵌入层（`goncembed`、`mobilegonc` 整包，gonc-gui 明确不纳入考虑）。

注意：`-kcp`（协商层 KCP 传输，P2P 默认启用）与 `-x2`（中继回退代理）**不在**裁剪之列——它们只属于安全协商与代理机制，与同名的桥接功能无关。共享机制（listen/dial、安全协商、TLS 证书、拷贝循环、acl）保留为内部实现。

## Considered Options

- 渐进裁剪、特性开关保留旧功能——否决：维护面不减，违背最小内核目的。
- 保留嵌入层待将来 GUI 复用——否决：三条暗道（合成 CLI 字符串/刮日志/回环 HTTP）正是本次要消除的浅 seam。

## Consequences

- gonc-gui 及其 Android 端与新版不兼容，且无迁移路径（有意为之）。
- 将来恢复任一被裁功能，在新注册表架构下按"一个文件 + 一行注册"加回。
