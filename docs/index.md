# 欢迎使用 gonc

[![GitHub license](https://img.shields.io/github/license/threatexpert/gonc)](https://github.com/threatexpert/gonc/blob/main/LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/threatexpert/gonc)](https://github.com/threatexpert/gonc/stargazers)

**gonc** 是具备 NAT 穿透的 P2P 会话与 SOCKS5 组网工具：以会话密钥相认的双方直连（必要时中继），并在其上承载隧道化的 SOCKS5 代理。

---

## 核心特性

<div class="grid cards" markdown>

-   :material-lan-connect: **P2P 会话**
    ---
    无需公网 IP，双方约定同一会话密钥即互连。自动经信令交换地址、穿透 NAT；同网段自动走 LAN 发现直连；穿透失败可经中继回退。

-   :material-lock: **默认加密**
    ---
    P2P 会话默认叠加 TLS1.3（UDP 场景 KCP+DTLS），不加旗标也是安全高性能的；可按合规或性能需求切换 PSK/ECDHE 与 TLS/DTLS/ss/dss 密码套件。

-   :material-tunnel: **链路隧道**
    ---
    在 P2P 会话之上为本地提供 SOCKS5 入口，浏览器等普通应用直接享用 P2P 链路；对端 `--linkagent` 常驻作出口。

-   :material-socket: **SOCKS5 全家**
    ---
    独立服务端（鉴权/ACL/UDP ASSOCIATE/DNS 转发/上游代理链）、独立客户端、隧道内 SOCKS5 三种形态。

</div>

---

## 🚀 快速开始

=== "Go Install（推荐）"

    如果你已安装 Go 环境 (1.24+)：
    ```bash
    go install github.com/threatexpert/gonc/v4/cmd/gonc@latest
    $HOME/go/bin/gonc
    ```

=== "Windows"

    1. 下载 [gonc.exe](https://www.gonc.cc/gonc.exe)
    2. 放入 `C:\Windows\System32` 或加入 PATH 环境变量

=== "Linux / macOS"

    从 [GitHub Releases](https://github.com/threatexpert/gonc/releases) 下载对应架构的二进制：
    ```bash
    curl -L https://www.gonc.cc/gonc_linux_amd64 -o gonc
    chmod +x gonc
    ```

Win7 用户请使用 [Win7 专用构建](install.md#win7)。

## 第一次连接

```bash
# 一侧生成强会话密钥并打印（也可以自己想一个）
gonc p2p .

# 两台机器各自执行（同一个密钥）
gonc p2p MyStr0ngK3y
```

两台都没有公网 IP 的机器就此互连：stdio 双向桥接，Ctrl-C 干净收尾。

## 下一步

- [核心概念](concepts.md)：P2P 会话、信令、LAN 发现、中继回退、链路隧道
- [命令参考](guide/p2p.md)：`p2p` / [`socks5`](guide/socks5.md) / [`nat-check`](guide/nat-check.md)
- [常用场景](cookbook.md)：从互传文件到内网穿透的完整示例
- [v3 迁移指南](migrate-v3.md)：从旧版 netcat 风格语法一次性迁移
