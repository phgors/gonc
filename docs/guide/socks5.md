# 命令参考：socks5

独立 SOCKS5 组网形态（不依赖 P2P 会话）。`server` 在本地监听并对外提供 SOCKS5/HTTP 代理服务；`client` 经指定的 SOCKS5 代理出网连接目标。隧道内 SOCKS5（链路隧道）请用 [`gonc p2p --link`](p2p.md#旗标链路隧道)。

## socks5 server

```text
gonc socks5 server <listen-port> [旗标]
```

任何 SOCKS5 客户端可用你作出网口。默认仅开放 CONNECT。

```bash
gonc socks5 server 1080                                  # 最简服务端
gonc socks5 server 1080 --auth user:pass123456 --udp     # 鉴权 + UDP
gonc socks5 server 1080 --tls --psk Str0ngK3yA           # 加密服务端
gonc socks5 server 1080 --upstream socks5s://1.2.3.4:3080?psk=key1   # 上游代理链
```

**旗标：服务**

| 旗标 | 说明 |
| --- | --- |
| `--auth user:pass` | SOCKS5 用户名/密码鉴权 |
| `--udp` | 允许 UDP ASSOCIATE（UDP 应用与 DNS 经代理出网） |
| `--bind` | 允许 SOCKS5 BIND 命令 |
| `--acl <file>` | ACL 文件，约束出网目标 |
| `--upstream <chain>` | 上游代理链（仅 TCP CONNECT 转发），URL 格式逗号分隔 |
| `--outbound-bind <ips>` | 出站连接的本地源地址，逗号分隔多个 |
| `--server-ip <ip>` | BIND/UDP ASSOCIATE 对外通告的服务器 IP |

**旗标：监听器**

| 旗标 | 说明 |
| --- | --- |
| `--http` | 同时启用 HTTP 代理 |
| `--tls` | 监听连接启用 TLS 加密 |
| `--psk <key>` | 预共享密钥（与 `--tls` 搭配防中间人） |
| `--kcp` | 监听连接使用 KCP（UDP）加速 |

## socks5 client

```text
gonc socks5 client --proxy <socks5-url> <target-host> <target-port>
```

以 SOCKS5 客户端形态经指定代理连接目标主机，stdio 与目标双向桥接。

代理地址格式：`socks5://[user:pass@]host:port`；加密代理可用 `socks5s://host:port?psk=key`（或 `--tls --psk`）。

```bash
gonc socks5 client --proxy socks5://user:pass@1.2.3.4:1080 example.com 443
gonc socks5 client --proxy socks5s://1.2.3.4:1080?psk=Str0ngK3yA example.com 443
```

| 旗标 | 说明 |
| --- | --- |
| `--proxy <url>` | SOCKS5 代理地址（必填） |
| `--tls` | 到代理的连接启用 TLS |
| `--psk <key>` | 预共享密钥（与 `--tls` 搭配） |
| `--kcp` | 到代理的连接使用 KCP（UDP） |

## 隧道内 SOCKS5

P2P 会话上的 SOCKS5 形态（含 ACL 约束）属于链路隧道，见[常用场景 · 链路隧道](../cookbook.md#链路隧道与-linkagent)。
