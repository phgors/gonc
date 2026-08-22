# 架构总览

面向阅读与跟踪代码的模块地图：包职责、分层依赖与两条核心链路
（P2P 建连控制面、SOCKS5 隧道数据面）。术语见[核心概念](concepts.md)；
v4 起能力包公共化在 `pkg/`（ADR-0006），编排与 CLI 留 `internal/`
（ADR-0003 收窄）；CLI 为 cobra 子命令树（ADR-0002）。

## 包职责地图

**公共层 `pkg/*`（v4 对外承诺面，库消费者只允许依赖这里）**

| 包 | 职责 | 关键文件 |
|---|---|---|
| `pkg/easyp2p` | 打洞核心：信令 seam（真 MQTT + 内存回环双 adapter）、STUN/NAT 探测、候选规划器（（候选、回合、角色）三元组的单一决胜来源）、TCP/UDP 穿透执行器、多候选竞速核心、LAN 发现 | `p2p.go`、`signaling.go`、`mqtt_signal.go`、`stun.go`、`p2p_planner.go`、`p2p_strategy.go`、`p2p_race.go`、`lan.go` |
| `pkg/secure` | 安全协商：按配置把裸连接升级为 TLS/DTLS/ss/dss 加密连接（UDP 可叠 KCP，v4 新增 `kcp-under-tls` 反序叠加）并派生密钥材料；证书生成与 PSK 派生（v4 新增 RSA 2048 确定性派生） | `negotiation.go`、`conn.go`、`cert.go`、`utils.go` |
| `pkg/mux` | 多路复用原语：引擎无关会话（smux/yamux，配置收口 `NewSession`）、流（带占位地址）、`net.Listener` 适配 | `session.go`、`listener.go` |
| `pkg/socks5` | SOCKS5 原语族：协议编解码（握手/请求/响应、UDP 中继帧）、三命令 handler（直连与隧道两种挂法）、SOCKS5/HTTP 首字节分流（`ServeProxyOnTunnel`）、PROXY protocol v1/v2 剥离、链式上游 client 族（ProxyClient/HttpConnectClient/Socks5Client）、BIND 共享监听器 | `socks5u.go`、`pp.go`、`httpproxy.go`、`proxyclient.go` |
| `pkg/netx` | 传输底座（仅标准库）：一洞多会话（UDPSession 族）、绑定 UDP（BoundUDPConn，含重建自救）、多端口竞速连接（RaceConn）、长度帧层（FramedConn，优雅半关闭）、双向桥接与关闭判别（BidirectionalCopy/IsExpectedNetClose）、conn 包装族（PipeConn/DummyAddr 等）、ctx 感知 IO、跨平台 socket 选项 | `UDPSession.go`、`UDPConn.go`、`race_conn.go`、`framedconn.go`、`copyutil.go`、`wrapconn.go` |
| `pkg/acl` | 访问控制：deny/allow 规则解析与出入站裁决（SOCKS5 各路径依赖） | `acl.go` |

**编排层 `internal/*`（pkg 的第一个消费者，CLI 参考实现）**

| 包 | 职责 | 关键文件 |
|---|---|---|
| `cmd/gonc` | 唯一 main 入口（薄壳，仅调 `cli.Execute`） | `main.go` |
| `internal/cli` | cobra 子命令树（`p2p` / `socks5 server\|client` / `nat-check`）；旗标直接绑进 apps 结构化构造器，只做绑定与调用 | `cli.go`、`p2p.go`、`socks5.go`、`nat_check.go` |
| `internal/apps` | 编排参考实现：结构化构造器、主执行管线、P2P 编排（模式选择/竞速调度/会合/中继/密码决策）、L;R 握手与端口仲裁（`GlobalPortRegistry`）、DNS UDP→TCP 旁路、`:mux`/`:s5s` 注册表、独立 SOCKS5 服务端组装 | `constructors.go`、`nc.go`、`p2p_orchestration.go`、`registry.go`、`mux.go`、`socks5apps.go`、`proxyserver.go`、`proxyclient_apps.go`、`s5s.go` |
| `internal/termout` | 终端输出：日志器、进度统计（pkg 层以本地等价构造器解耦） | `logger.go`、`progress.go` |

## 分层依赖

依赖只允许自上而下；`pkg` 禁止 import `internal`（仓库根
`deps_invariants_test.go` 守护闭包与白名单边）；`netx/acl` 仅标准库
（golang.org/x/* 视为准标准库）。

```mermaid
graph TD
    CMD["cmd/gonc<br/>main 薄壳"] --> CLI["internal/cli<br/>cobra 子命令树"]
    CLI --> APPS["internal/apps<br/>构造器 · 编排 · L;R 握手 · 端口仲裁"]
    APPS --> P2P["pkg/easyp2p<br/>信令 · STUN · 规划器 · 穿透 · 竞速"]
    APPS --> MUXP["pkg/mux<br/>会话原语 smux/yamux"]
    APPS --> S5P["pkg/socks5<br/>编解码 · handler · 链式上游"]
    APPS --> NETX["pkg/netx<br/>UDP 会话 · 帧层 · 桥接"]
    APPS --> SEC["pkg/secure<br/>TLS/DTLS/ss/dss + KCP"]
    APPS --> ACL["pkg/acl"]
    APPS --> TERM["internal/termout"]
    P2P --> NETX
    P2P --> SEC
    P2P --> TERM
    SEC --> NETX
    MUXP --> NETX
    S5P --> ACL
    S5P --> NETX
    S5P --> SEC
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
        ORC->>ORC: socks5.CreateSocks5UDPClient（中继 PacketConn）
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
        ORC->>ORC: handleMuxConnection（:mux 形态，会话走 pkg/mux）
    else 普通会话
        ORC->>ORC: stdio 双向桥接
    end
```

并发竞速（`--p2p-with-lan`）时，公网与 LAN 两条路径各自包一份选项收束到
`dialP2P`，由 `easyp2p.ServeRace`/`RaceCandidates` 仲裁：首条验证连接胜出，
败者在途拨号以类型化原因取消。

库消费者视角的最小链路见 `examples/xmlinker-minimal`：信令接缝
（`LoopbackSignalHub`/MQTT）→ `Easy_P2P_MPWithOptions` 打洞 →
`secure.DoNegotiationContext`（可配 `kcp-under-tls`）→ `mux.NewSession`
→ `socks5.ServeProxyOnTunnel`/`HandleSocks5ClientOnStream` 挂流。

## SOCKS5 隧道数据面

链路隧道（`--link`/`--linkagent`）建立后的数据面：本地 SOCKS5 入口的
流量经 mux 流复用单条 P2P 加密连接，在对端出口访问目标。

```mermaid
graph LR
    APP["本地应用<br/>(浏览器)"] -->|"SOCKS5/HTTP"| L5["L 端 runLinkListener<br/>s5:// 本地监听"]
    L5 -->|"socks5.ServeProxyOnTunnel<br/>tcp://host:port 帧"| MUXL["pkg/mux 会话<br/>多流复用"]
    MUXL -->|"NegotiatedConn<br/>TLS/DTLS/ss + KCP"| P2P["P2P 打洞连接<br/>(UDP/TCP)"]
    P2P --> NEG2["对端加密层"]
    NEG2 --> MUXR["pkg/mux 会话"]
    MUXR -->|"startRemoteStreamAcceptLoop<br/>socks5.HandleSocks5ClientOnStream"| RC["socks5.HandleRemoteTCPConnect<br/>ACL → 拨号目标"]
    RC -->|"tcp:// OK/ERROR"| TGT["目标服务器"]
```

要点：

- **流协议**：每条 mux 流首行 `tcp://host:port\n` 或 `udp://host:port\n`
  表达目标，`OK\n`/`ERROR: …\n` 回报结果；UDP 载荷再包一层 SOCKS5 UDP 头
  + 2 字节长度前缀（`pkg/socks5/socks5u.go`）。
- **端口仲裁**：linkagent 侧本地监听口登记在 `GlobalPortRegistry`
  （apps 编排全局，故意不进 pkg）——Legacy 持有者不可被踢；新请求携带的
  指纹与持有者匹配才允许抢占（关闭旧监听强制旧会话退出）。BIND 共享
  监听原语在 `pkg/socks5`（BindManager），跨会话单例由 apps 注入。
- **pp=v2**：L 端监听开启 `pp=v2` 时，每条流在 `OK` 后前置一个
  PROXY protocol v2 头，把真实客户端地址透传给目标业务。
- **上游与 DNS**：linkagent 可配隧道上游代理（仅 TCP CONNECT）；
  上游无 UDP 能力时 DNS（53 端口）走 UDP→TCP 旁路转发到
  `DNSForwardAddr`（旁路实现留 apps，经 `DNSForwardHook` 注入），
  其余 UDP 一律拒绝。
