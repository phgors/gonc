# 03 — 裁剪：远程 shell、透明代理与端口转发

**What to build:** 远程 shell（`:sh` 与 pty/伪终端协议全家）、透明代理/魔法IP/MagicDNS 整族（`:tp`、UDP 透明代理、127.x.y.z 编码）与端口转发连根删除。链路隧道收窄为纯本地 SOCKS5 监听（`s5://` 与端口两种形态），`x://` 透明代理形态随魔法IP 一起消失。

**Blocked by:** 02 — 裁剪：plain-nc CLI 面与外部命令执行

**Status:** ready-for-agent

- [ ] `:sh`、pty 启动/伪终端协议/进程包装代码删除
- [ ] 透明代理/魔法IP/MagicDNS/端口转发代码删除
- [ ] 链路隧道只剩本地 SOCKS5 形态且可用（01 特征化测试的隧道路径全绿）
- [ ] 全量测试绿
