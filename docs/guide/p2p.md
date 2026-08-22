# 命令参考：p2p

```text
gonc p2p <session-key> [旗标]
```

以会话密钥与对端建立 P2P 会话。双方使用同一会话密钥相认，自动经信令交换地址并穿透 NAT；同网段时自动走 LAN 发现直连，穿透失败可经中继回退。不带 `--plain` 时默认叠加 TLS（UDP 场景叠加 KCP+DTLS）。

**session-key 形态：**

| 形态 | 含义 |
| --- | --- |
| `<key>` | 直接指定会话密钥 |
| `@<file>` | 从文件读入 |
| `.` | 生成随机强密钥并打印 |

**示例：**

```bash
gonc p2p my-secret-key                 # 双方同跑即互连
gonc p2p @psk.txt --link 1080          # 本地 1080 开 SOCKS5 入口（链路隧道）
gonc p2p @psk.txt --linkagent          # 常驻端：作对端出口
gonc p2p @psk.txt --wait               # 一侧等待、一侧发起（会合形态）
gonc p2p @psk.txt --relay-fallback socks5://1.2.3.4:1080   # 穿透失败走中继
gonc p2p @psk.txt --lan                # 同网段直连
```

## 旗标：会合与路由

| 旗标 | 说明 |
| --- | --- |
| `--lan` | LAN 发现：同网段组播握手直连，不经信令与穿透 |
| `--lan-passive` | 低频 LAN 发现模式，适合长期在线的应答端（隐含 `--lan`） |
| `--p2p-with-lan` | 常规 P2P 与 LAN 发现并发竞速 |
| `-W, --wait` | 会合形态：等待对端 hello 再发起连接 |
| `-H, --hello` | 会合形态：发起前先向对端打招呼 |
| `--relay <url>` | SOCKS5 中继，格式 `socks5://[user:pass@]host:port` |
| `--relay-fallback <url>` | 中继回退：穿透失败后才经此 SOCKS5 转发 |
| `--stun <list>` | STUN 服务器列表，逗号分隔、`@文件` 或 URL（每行一个） |
| `--broker <list>` | MQTT broker（信令）服务器列表 |
| `--local ip:port` | 本地出口绑定 |

## 旗标：加密与传输

| 旗标 | 说明 |
| --- | --- |
| `--plain` | 不启用默认加密（默认 P2P 会话自动叠加 TLS 与密钥） |
| `--tls` | 显式启用 TLS（默认已启用；UDP 下推导为 DTLS） |
| `--ss` | shadow stream：轻量低特征加密传输 |
| `--kcp` | KCP（UDP 加速）传输，UDP 场景的默认加速层 |
| `-u, --udp` | UDP 传输（P2P 默认启用 KCP+TLS 时即走 UDP） |
| `--acl <file>` | ACL 文件，约束隧道内 SOCKS5 的出网行为 |
| `--ipv4` / `--ipv6` | 仅使用 IPv4 / IPv6 |

## 旗标：链路隧道

| 旗标 | 说明 |
| --- | --- |
| `--link <spec>` | 链路隧道：本地 SOCKS5 入口，如 `1080`（本地端口）、`L;R` 或 `s5://` 形态 |
| `--linkagent` | 链路隧道的常驻端：接受对端多路复用流作为其出口 |

## 旗标：状态与输出

| 旗标 | 说明 |
| --- | --- |
| `--report-url <url>` | P2P 状态上报 API（阶段/网络/模式/对端实时可见） |
| `--qr` | 在终端打印会话密钥二维码 |
| `-P, --progress` | 显示传输进度 |
| `-q, --quiet` | 减少日志输出 |

## 说明

- **会话密钥**派生信令主题，双方必须一致；密钥强度决定会话安全下限，建议 `gonc p2p .` 生成。
- **KCP 默认**：UDP 传输叠加 KCP 加速与 DTLS 加密，不需显式旗标。
- **自定义基础设施**：受限环境用 `--stun`、`--broker` 自建信令与探测。
- 连不上时先跑 [`gonc nat-check`](nat-check.md) 分清是哪侧网络的问题。
