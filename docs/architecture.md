# 架构总览

面向阅读与跟踪代码的模块地图：包职责、分层依赖与两条核心链路
（P2P 建连控制面、SOCKS5 隧道数据面）。术语见[核心概念](concepts.md)；
实现包全部在 `internal/` 墙内（ADR-0003），CLI 为 cobra 子命令树（ADR-0002）。

## 包职责地图

| 包 | 职责 | 关键文件 |
|---|---|---|
| `cmd/gonc` | 唯一 main 入口（薄壳，仅调 `cli.Execute`） | `main.go` |
| `internal/cli` | cobra 子命令树（`p2p` / `socks5 server\|client` / `nat-check`）；旗标直接绑进 apps 结构化构造器，只做绑定与调用 | `cli.go`、`p2p.go`、`socks5.go`、`nat_check.go` |
| `internal/apps` | 应用层：结构化构造器（配置组装与派生决策）、主执行管线、P2P 编排（模式选择/竞速调度/会合/中继/密码决策）、内置应用注册表（`:mux`/`:s5s`）与 SOCKS5 全家（隧道服务端、独立服务端/客户端、BIND 监听、PROXY protocol） | `constructors.go`、`nc.go`、`p2p_orchestration.go`、`registry.go`、`mux.go`、`socks5u.go`、`proxyserver.go`、`proxyclient.go`、`s5s.go` |
| `internal/easyp2p` | 打洞核心：信令 seam（真 MQTT + 内存回环双 adapter）、STUN/NAT 探测、候选规划器（（候选、回合、角色）三元组的单一决胜来源）、TCP/UDP 穿透执行器、多候选竞速核心、LAN 发现 | `p2p.go`、`signaling.go`、`mqtt_signal.go`、`stun.go`、`p2p_planner.go`、`p2p_strategy.go`、`p2p_race.go`、`lan.go` |
| `internal/netx` | 传输底座：一洞多会话（UDPSession 族）、绑定 UDP（BoundUDPConn，含重建自救）、多端口竞速连接（RaceConn）、长度帧层（FramedConn，优雅半关闭）、conn 包装族（PipeConn/DummyAddr 等）、ctx 感知 IO、跨平台 socket 选项 | `UDPSession.go`、`UDPConn.go`、`race_conn.go`、`framedconn.go`、`wrapconn.go` |
| `internal/secure` | 安全协商：按配置把裸连接升级为 TLS/DTLS/ss/dss 加密连接（UDP 可叠 KCP）并派生密钥材料；证书生成与 PSK 派生 | `negotiation.go`、`conn.go`、`cert.go`、`utils.go` |
| `internal/acl` | 访问控制：deny/allow 规则解析与出入站裁决（SOCKS5 各路径依赖） | `acl.go` |
| `internal/termout` | 终端输出：日志器、进度统计 | `logger.go`、`progress.go` |

## 分层依赖

依赖只允许自上而下；`netx` 之下只有标准库。

```mermaid
graph TD
    CMD["cmd/gonc<br/>main 薄壳"] --> CLI["internal/cli<br/>cobra 子命令树"]
    CLI --> APPS["internal/apps<br/>构造器 · 执行管线 · 编排 · :mux/:s5s"]
    APPS --> P2P["internal/easyp2p<br/>信令 · STUN · 规划器 · 穿透 · 竞速"]
    APPS --> NETX["internal/netx<br/>UDP 会话 · 帧层 · conn 包装"]
    APPS --> SEC["internal/secure<br/>TLS/DTLS/ss/dss + KCP"]
    APPS --> ACL["internal/acl"]
    APPS --> TERM["internal/termout"]
    P2P --> NETX
    P2P --> SEC
    P2P --> TERM
    SEC --> NETX
```

## P2P 建连控制面

`gonc p2p <key>` 从旗标到加密连接的完整链路（两端对称）：

```mermaid
sequenceDiagram
    participant U as 用户/浏览器
    participant CLI as cli · NewP2PConfig
    participant ORC as apps · dialP2P（编排）
    participant SIG as easyp2p · 信令(MQTT)
    participant STUN as easyp2p · STUN
    participant TRV as easyp2p · 穿透执行器
    participant NEG as secure · 协商

    U->>CLI: gonc p2p key --link 1080
    CLI->>ORC: RunParsed → RunP2PSession（模式分派）
    opt 会合形态（--wait / --hello）
        ORC->>SIG: SYN@salt / ACK@salt（MqttWait/HelloSession）
        SIG-->>ORC: 对端 salt（派生单对 topic）
    end
    ORC->>ORC: 密码套件决策（plain/ss/tls）
    opt 中继（--relay / --relay-fallback）
        ORC->>ORC: CreateSocks5UDPClient（中继 PacketConn）
    end
    ORC->>STUN: DetectNATAddressInfoContext（探测本端出口/NAT 类型）
    ORC->>SIG: 加密地址交换（MQTT_SecureExchangeWithSession）
    SIG-->>ORC: 对端地址/公钥/能力 → ECDHE 共享密钥
    ORC->>ORC: PlanSession → 候选排序剪枝
    loop 问规划器、跑执行器
        ORC->>SIG: syncPunchRound（回合同步）
        ORC->>TRV: Auto_P2P_TCP/UDP_NAT_Traversal（打洞）
        TRV-->>ORC: 原始连接（或失败换下一候选）
    end
    ORC->>NEG: p2pSecureNegotiation（套件叠加为 NegotiatedConn）
    NEG-->>ORC: 加密连接 + 密钥材料 + 断开上报钩子
    ORC->>ORC: HandleConnection → handleP2PConnection
    opt 链路隧道（--link / --linkagent / hello mux=1）
        ORC->>ORC: handleMuxConnection（:mux 形态）
    else 普通会话
        ORC->>ORC: stdio 双向桥接
    end
```

并发竞速（`--p2p-with-lan`）时，公网与 LAN 两条路径各自包一份选项收束到
`dialP2P`，由 `easyp2p.ServeRace`/`RaceCandidates` 仲裁：首条验证连接胜出，
败者在途拨号以类型化原因取消。

## SOCKS5 隧道数据面

链路隧道（`--link`/`--linkagent`）建立后的数据面：本地 SOCKS5 入口的
流量经 mux 流复用单条 P2P 加密连接，在对端出口访问目标。

```mermaid
graph LR
    APP["本地应用<br/>(浏览器)"] -->|"SOCKS5/HTTP"| L5["L 端 runLinkListener<br/>s5:// 本地监听"]
    L5 -->|"ServeProxyOnTunnel<br/>tcp://host:port 帧"| MUXL["mux 会话 (smux)<br/>多流复用"]
    MUXL -->|"NegotiatedConn<br/>TLS/DTLS/ss + KCP"| P2P["P2P 打洞连接<br/>(UDP/TCP)"]
    P2P --> NEG2["对端加密层"]
    NEG2 --> MUXR["mux 会话"]
    MUXR -->|"startRemoteStreamAcceptLoop<br/>handleSocks5ClientOnStream"| RC["handleRemoteTCPConnect<br/>ACL → 拨号目标"]
    RC -->|"tcp:// OK/ERROR"| TGT["目标服务器"]
```

要点：

- **流协议**：每条 mux 流首行 `tcp://host:port\n` 或 `udp://host:port\n`
  表达目标，`OK\n`/`ERROR: …\n` 回报结果；UDP 载荷再包一层 SOCKS5 UDP 头
  + 2 字节长度前缀（`socks5u.go`）。
- **端口仲裁**：linkagent 侧本地监听口登记在 `GlobalPortRegistry`——
  Legacy 持有者不可被踢；新请求携带的指纹与持有者匹配才允许抢占
  （关闭旧监听强制旧会话退出）。
- **pp=v2**：L 端监听开启 `pp=v2` 时，每条流在 `OK` 后前置一个
  PROXY protocol v2 头，把真实客户端地址透传给目标业务。
- **上游与 DNS**：linkagent 可配隧道上游代理（仅 TCP CONNECT）；
  上游无 UDP 能力时 DNS（53 端口）走 UDP→TCP 旁路转发到
  `DNSForwardAddr`，其余 UDP 一律拒绝。
