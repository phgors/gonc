# 架构总览

面向阅读与跟踪代码的模块地图：包职责、分层依赖与两条核心链路
（P2P 建连控制面、SOCKS5 隧道数据面）。术语见[核心概念](concepts.md)；
应用实现包在 `internal/` 墙内（ADR-0003），CLI 为 cobra 子命令树
（ADR-0002）；NAT 穿透库 `p2p/` 为嵌套独立 Go module（ADR-0015，
根模块经 `replace` 消费、导入路径不变，测试须在 `p2p/` 下另跑）。

## 包职责地图

| 包 | 职责 | 关键文件 |
|---|---|---|
| `cmd/gonc` | 唯一 main 入口（薄壳，仅调 `cli.Execute`） | `main.go` |
| `internal/cli` | cobra 子命令树（`p2p` / `socks5 server\|client` / `nat-check`）；旗标直接绑进 apps 结构化构造器，只做绑定与调用 | `cli.go`、`p2p.go`、`socks5.go`、`nat_check.go` |
| `internal/apps` | 应用层：结构化构造器（配置组装与派生决策）、主执行管线、P2P 编排（呼叫/等待两侧均经 `p2p.Dial`/`p2p.Listen` 门面，四事件回调接进度与状态上报；SOCKS5 中继经适配器注入中继缝；非会合旧对称直拨形态暂留内部链路）、内置应用分发（`:mux`/`:s5s`，ADR-0009 直函数分发）与 SOCKS5 全家（协议层含 UDP 数据报编解码与长度前缀成帧、客户端、隧道数据面、独立服务端、BIND 监听池、端口仲裁） | `constructors.go`、`nc.go`、`session_runtime.go`、`p2p_orchestration.go`、`relay_adapter.go`、`mux.go`、`socks5proto.go`、`socks5client.go`、`socks5_tunnel.go`、`proxyserver.go`、`proxyclient.go`、`socks5bind.go`、`portarbiter.go`、`routeprobe.go`、`natcheck.go`、`s5s.go` |
| `p2p`（原 internal/easyp2p，独立 Go module，ADR-0015） | 打洞核心与 Listen/Dial 门面（ADR-0014）：信令 seam（真 MQTT + 内存回环双 adapter）、常驻接纳器（等待侧并行接纳，ADR-0013；经门面消费、符号非导出）、STUN/NAT 探测、候选规划器（（候选、回合、角色）三元组的单一决胜来源）、TCP/UDP 穿透执行器、同网路由与私网探测、中继拨号器缝（RelayDialer，协议无关）；门面 `p2p.Listen`/`p2p.Dial` 返回协商完毕、内嵌 net.Conn 且携带 tid 元数据的 `p2p.Conn`；库中立（密钥材料/主题前缀/日志器/品牌服务器归调用方，默认清单仅中立公共设施）；库开发文档见 `docs/p2p-library.md`，使用示例 `p2p/example_test.go` 与 `p2p/examples/echo` | `facade.go`、`listen.go`、`dial.go`、`relay_dialer.go`、`p2p.go`、`signaling.go`、`wait_acceptor.go`、`mqtt_signal.go`、`stun.go`、`p2p_planner.go`、`p2p_strategy.go`、`lan_probe.go` |
| `p2p/netx` | 传输底座：一洞多会话（UDPSession 族）、绑定 UDP（BoundUDPConn，含重建自救）、多端口竞速连接（RaceConn）、长度帧层（FramedConn，优雅半关闭）、conn 包装族（PipeConn/DummyAddr 等）、ctx 感知 IO、跨平台 socket 选项 | `UDPSession.go`、`UDPConn.go`、`race_conn.go`、`framedconn.go`、`wrapconn.go` |
| `p2p/secure` | 安全协商：按配置把裸连接升级为 TLS/DTLS/ss/dss 加密连接（UDP 可叠 KCP）并派生密钥材料；证书生成与 PSK 派生；套件决策矩阵单一来源（NegotiationIntent，ADR-0010） | `negotiation.go`、`intent.go`、`conn.go`、`cert.go`、`utils.go` |
| `internal/acl` | 访问控制：deny/allow 规则解析与出入站裁决、出站选址（本地优先×远端候选，路由探测经 RouteProbe 注入、生产探针在 apps/routeprobe.go——acl 自身零网络 IO） | `acl.go` |
| `internal/termout` | 终端输出：日志器、进度统计 | `logger.go`、`progress.go` |

## 分层依赖

依赖只允许自上而下；`netx` 之下只有标准库。

```mermaid
graph TD
    CMD["cmd/gonc<br/>main 薄壳"] --> CLI["internal/cli<br/>cobra 子命令树"]
    CLI --> APPS["internal/apps<br/>构造器 · 执行管线 · 编排 · :mux/:s5s"]
    APPS --> P2P["p2p<br/>Listen/Dial 门面 · 信令 · 接纳器 · 穿透"]
    APPS --> NETX["p2p/netx<br/>UDP 会话 · 帧层 · conn 包装"]
    APPS --> SEC["p2p/secure<br/>TLS/DTLS/ss/dss + KCP"]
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
    participant SIG as p2p · 信令(MQTT)
    participant STUN as p2p · STUN
    participant TRV as p2p · 穿透执行器
    participant NEG as secure · 协商

    U->>CLI: gonc p2p key --link 1080
    CLI->>ORC: RunParsed → RunP2PSession（模式分派）
    alt 呼叫侧（--hello / --link，keep-open 循环）
        ORC->>SIG: SYN@salt 等待 ACK@salt（MQTTHelloSession）
        SIG-->>ORC: 对端 salt（派生单对 topic）
        ORC->>ORC: dialP2PFromSalt（尾段共用）
    else 等待侧（--wait / --linkagent，接纳器常驻，ADR-0013）
        ORC->>SIG: 常驻订阅 wait 主题（WaitAcceptor）
        SIG-->>ORC: SYN 按 tid 三态认领（占额/幂等/超限丢弃）
        ORC->>ORC: 每对端一条「ACK → dialP2PFromSalt」流水线（并行）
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
    ORC->>ORC: HandleConnection → handleNegotiatedConnection
    alt 链路隧道（--link / --linkagent）
        ORC->>ORC: spawnBuiltinApp(:mux) 接管 IO（自建 smux 会话）
    else 普通会话
        ORC->>ORC: stdio 双向桥接
    end
```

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
- **端口仲裁**：linkagent 侧本地监听口由 `portRegistry`（portarbiter.go）
  跨会话裁决——Legacy 持有者不可被踢；新请求携带的指纹与持有者匹配
  才允许抢占（关闭旧监听强制旧会话退出）；协议处理器只问
  `Acquire`/release，不内联操作注册表。
- **pp=v2**：L 端监听开启 `pp=v2` 时，每条流在 `OK` 后前置一个
  PROXY protocol v2 头，把真实客户端地址透传给目标业务。
