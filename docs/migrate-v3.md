# v3 迁移指南：新旧命令映射表

v3 起 gonc 的 CLI 更换为 cobra 子命令树，netcat 风格语法（含 `host port -l` 参数重排）一次性废弃，无兼容层。本文是发布说明的定稿映射表，脚本可按表一次性迁移。

## 命令映射

### P2P 会话

| 旧命令 | 新命令 |
| --- | --- |
| `gonc -p2p <key>` | `gonc p2p <key>` |
| `gonc -p2p @psk.txt` | `gonc p2p @psk.txt` |
| `gonc -psk .`（生成密码打印退出） | `gonc p2p .`（生成会话密钥） |
| `gonc -p2p <key> -W` / `-mqtt-wait` | `gonc p2p <key> --wait` |
| `gonc -p2p <key> -H` / `-mqtt-hello` | `gonc p2p <key> --hello` |
| `gonc -p2p <key> -lan` | `gonc p2p <key> --lan` |
| `gonc -p2p <key> -lan-passive` | `gonc p2p <key> --lan-passive` |
| `gonc -p2p <key> -p2p-with-lan` | `gonc p2p <key> --p2p-with-lan` |
| `gonc -p2p <key> -x2 socks5://h:p` | `gonc p2p <key> --relay-fallback socks5://h:p` |
| `gonc -p2p <key> -x socks5://h:p` | `gonc p2p <key> --relay socks5://h:p` |
| `gonc -p2p <key> -link 1080`（链路隧道） | `gonc p2p <key> --link 1080` |
| `gonc -p2p <key> -linkagent` | `gonc p2p <key> --linkagent` |
| `gonc -p2p <key> -P` | `gonc p2p <key> --progress` |
| `gonc -p2p <key> -qr` | `gonc p2p <key> --qr` |
| `gonc -p2p <key> -p2p-report-url <url>` | `gonc p2p <key> --report-url <url>` |

P2P 会话默认仍自动叠加 TLS（UDP 场景 KCP+DTLS），无需旗标。

### 旗标改名（p2p 下）

| 旧旗标 | 新旗标 |
| --- | --- |
| `-stunsrv <list>` | `--stun <list>` |
| `-mqttsrv <list>` | `--broker <list>` |
| `-local ip:port` | `--local ip:port` |
| `-plain` / `-tls` / `-ss` / `-kcp` / `-u` | `--plain` / `--tls` / `--ss` / `--kcp` / `--udp` |
| `-acl <file>` | `--acl <file>` |
| `-4` / `-6` | `--ipv4` / `--ipv6` |
| `-v=false` | `--quiet` |

### SOCKS5

| 旧命令 | 新命令 |
| --- | --- |
| `gonc -e ":s5s" -k -l 1080` | `gonc socks5 server 1080` |
| `gonc -e ":s5s -auth u:p -u" -k -l 1080` | `gonc socks5 server 1080 --auth u:p --udp` |
| `gonc -e ":s5s -b -http" -k -l 1080` | `gonc socks5 server 1080 --bind --http` |
| `gonc -e ":s5s -x <chain>" -k -l 1080` | `gonc socks5 server 1080 --upstream <chain>` |
| `gonc -e ":s5s -local <ips>" -k -l 1080` | `gonc socks5 server 1080 --outbound-bind <ips>` |
| `gonc -e ":s5s -server-ip <ip>" -k -l 1080` | `gonc socks5 server 1080 --server-ip <ip>` |
| `gonc -e ":s5s" -kcp -k -l 1080` | `gonc socks5 server 1080 --kcp` |
| 传输加密 `-tls -psk <key>` | `--tls --psk <key>` |
| `gonc -x socks5://u:p@h:port host port` | `gonc socks5 client --proxy socks5://u:p@h:port host port` |

### NAT 检测

| 旧命令 | 新命令 |
| --- | --- |
| `gonc -nat-checker` | `gonc nat-check` |
| `gonc -nat-checker -u` | `gonc nat-check --udp` |
| `gonc -nat-checker -4` / `-6` | `gonc nat-check --ipv4` / `--ipv6` |
| `gonc -nat-checker -stunsrv a,b` | `gonc nat-check --stun a,b` |
| `gonc -nat-checker -local ip:port` | `gonc nat-check --local ip:port` |

## 已删除、无迁移目标

以下功能在 v3 裁剪批次中删除（详见 ADR-0001），没有等价命令：

- 原版 netcat 直连/监听/扫描（`gonc host port` / `gonc -l port`）
- `-e` 外部命令执行与 `:service` 远程调用
- 远程 shell（`:sh`/pty 全家）
- 透明代理、魔法IP/MagicDNS（`tp`/`udp_tproxy`，含 `x://` 链路隧道形态）
- 端口转发（`udp_forward`）
- KCP 桥（`:br`/`-kcpbr`）与端口轮换（`:pr`/`-port-rotate`）
- HTTP 文件共享（`httpfileshare`、`:httpserver`、`-sendfile`/`-writefile`）
- GUI/移动端嵌入层（`goncembed`、`mobilegonc`）

注意：`-kcp`（协商层 KCP 传输）与 `-x2`（中继回退）**保留**，分别对应 `--kcp` 与 `--relay-fallback`。

## 安装

```
go install github.com/threatexpert/gonc/v4/cmd/gonc@latest
```
