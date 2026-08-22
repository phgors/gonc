# 02 — 裁剪：plain-nc CLI 面与外部命令执行

**What to build:** 用户视角：直连 dial、TCP/UDP 监听、端口范围扫描、`-e` 外部命令执行、`:service` 远程调用、daemonize、`-sendfile`/`-writefile` 全部从 CLI 与内部调度中消失；P2P 会话、SOCKS5、NAT 检测等保留功能完全不受影响。共享机制（listen/dial、安全协商、TLS 证书、拷贝循环）保留为内部实现，只删 CLI 表面与专属实现。

**Blocked by:** 01 — SOCKS5 特征化测试网

**Status:** ready-for-agent

- [ ] 直连/监听/扫描/`-e`/`:service`/daemon/`-sendfile`/`-writefile` 旗标与专属实现删除
- [ ] 内置应用预初始化与连接调度中对应分支移除，共享机制保留
- [ ] 01 的特征化测试与既有 P2P 回环测试全绿
- [ ] 帮助输出与二进制体积显著缩小（人工确认）
