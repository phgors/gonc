# v4 库化调研：gonc 作为 xmlinker P2P/代理基础库

**结论先行：要重构。** gonc 当前全部实现包在 `internal/` 墙内（ADR-0003），Go 编译器
层面禁止外部 module 导入——不破墙就谈不上"基础库"。已定的重构方案是：**module 升
`/v4`，能力包（打洞/加密/传输原语/SOCKS5 原语）分层迁出到 `pkg/` 公共化，编排与 CLI
留在 `internal/` 作为参考实现**，同时把与 xmlinker 需求的三处协议硬差异补成可配置能力。

调研对象与范围：

- **需求方**：xmlinker（module `xingmo/linker`，需求文档
  `xmlinker/docs/REQUIREMENTS.md` v1.2.2）。其自有信令服务器（WebSocket Hub/JWT）与
  中继服务端**不在本次范围**；只取 P2P 建连与代理数据面，即四层：**打洞/NAT、加密
  协商、多路复用、隧道 SOCKS5**。
- **供给侧**：gonc v3（module `github.com/threatexpert/gonc/v3`，go 1.25.0）。
- xmlinker 仓库已有带测试的完整自研实现（`pkg/tunnel`、`pkg/mtls`、`pkg/multiplex`、
  `pkg/socks5` 等），其 `go.mod` 不依赖 gonc。本文只回答 gonc 侧怎么库化；采用后
  xmlinker 侧重叠自研包将被替换退役，属其仓库自己的调整，不在此展开。
- 信令：easyp2p 的 `SignalingSession` 接缝与 MQTT 参考实现随包迁出公共；xmlinker
  后续按接缝自写 WSS adapter 对接其自有服务器（不在本次范围）。

## 1. gonc 四层现状盘点

| 层 | 包 | 核心资产 | 关键入口 |
|---|---|---|---|
| 打洞/NAT | `internal/easyp2p` | 信令接缝（MQTT/Loopback 双实现）、STUN 判型、加密地址交换+ECDHE、候选规划器、TCP/UDP 穿透执行器（含生日悖论）、回合同步、IPv6 优先级 | `Easy_P2P_MPWithOptions`、`EasyP2PMPOptions.Signal` |
| 加密协商 | `internal/secure` | TLS/DTLS/ss/dss 四族 + KCP 叠加、口令派生 ECDSA 证书与 PSK 互验、ECDHE 密钥材料 | `DoNegotiationContext` → `NegotiatedConn` |
| 多路复用 | `internal/apps/mux.go`（smux/yamux 双引擎） | 会话创建、`muxListener` 适配 `net.Listener` | `createMuxSession` |
| 隧道 SOCKS5 | `internal/apps`（socks5u/proxyserver/proxyclient/pp_listener）+ `internal/acl` | 完整 SOCKS5 编解码与 CONNECT/BIND/UDP ASSOCIATE、独立 SOCKS5/HTTP 服务端、链式上游客户端、PROXY protocol v1/v2、deny/allow ACL | `ServeProxyOnTunnel`、`Socks5Client` |

可嵌入性现状（去全局化已完成的部分）：easyp2p 服务器清单与旋钮收进 `SessionSettings`
（context 携带），secure 旋钮收进 `NegotiationConfig`，apps 会话配置收进
`AppNetcatConfig`，并行会话互不渗透（`session_isolation_test.go` 验证）。刻意保留的
包级共享仅两处：`GlobalPortRegistry`（`mux.go`，端口抢占裁决）与 `globalBindManager`
（`socks5u.go`，BIND 监听复用）——两者都属编排语义，库化时随编排留在 internal。

## 2. 逐层差距与改造方案

### 2.1 打洞/NAT 层 → `pkg/easyp2p`

xmlinker NAT 需求映射：

| 需求 | gonc 现状 | 结论 |
|---|---|---|
| NAT-01 多策略引擎（IPv6直连>TCP>UDP>生日>中继） | 规划器统一裁决候选×回合×角色（`PlanSession`/`PlanNextAttempt`），网络优先级 `tcp6>tcp4>udp6>udp4`（`p2p.go` getNetworkPriority），同 LAN 优先（choosePunchRoute） | 语义覆盖，整包迁出即可 |
| NAT-02 IPv6 直连最高优先 | tcp6/udp6 全程支持，`-4/-6` 收窄 | 已具备 |
| NAT-03 TCP 打洞 | `Auto_P2P_TCP_NAT_Traversal`：并发拨号+监听 accept+punch-ACK 单选 | 已具备 |
| NAT-04 UDP 打洞→KCP | `Auto_P2P_UDP_NAT_Traversal`：PING→批量绑口→随机目的口 | 打洞已具备；KCP 承载差异见 2.2 |
| NAT-05 生日悖论 | `planPunchPorts` 的 RSP/RDP 模式内建于 UDP 执行器 | 已具备 |
| NAT-06 STUN 判型 | `DetectNATAddressInfoContext`（pion/stun，TCP/UDP 双传输，easy/hard/symm） | 已具备 |
| NAT-07 IPv6 受限探测 | 规划器按本端公网 IPv6 候选数剪枝（无地址不排 tcp6） | 语义等价 |
| NAT-08 候选收集 | 本机网卡/STUN 公网/服务器观察地址/LAN 发现四方汇聚 | 已具备 |

**差距：无硬差距。** 该层是 gonc 最完整、与 xmlinker 需求最贴合的资产，库化动作就是
整包迁出（含 `SignalingSession` 接缝、`MQTTSignalSession` 参考实现与
`LoopbackSignalHub` 测试实现——MQTT 参考实现同时是 xmlinker 自写 WSS adapter 时的
对照范例）。

### 2.2 加密协商层 → `pkg/secure`

xmlinker CRY/NAT-04 需求映射：

| 需求 | gonc 现状 | 结论 |
|---|---|---|
| CRY-01 口令派生 RSA2048 证书 | `DeriveECDSAPrivateKey`（HMAC-SHA256→ECDSA P-256）+ `GenerateECDSACertificate` + `VerifyPeerCertificateByPSK`；RSA 只有随机自签 `GenerateRSACertificate`，无口令派生 | **硬差距 ②**：补 RSA 口令派生 |
| CRY-02 TCP 走 TLS1.2+，UDP 走 KCP→TLS（弃 DTLS） | TCP 路径 `SecureLayer=tls1x` ✓；UDP 路径现状是编排层强制 `dtls/dss` + `KcpWithUDP` 把 KCP 叠在加密层**之上**（`p2p_orchestration.go:683-700`；`DoNegotiationContext` 先建 secure 层再包 KCP，`negotiation.go:243-318`） | **硬差距 ①**：叠层顺序需可配（KCP 在底、TLS 在上） |
| CRY-03 mTLS 双向认证 | PSK 互验（对端证书公钥比对），同一口令即信任，语义等价 xmlinker 的共享口令信任模型 | 已具备 |
| CRY-04 套件白名单（AES-GCM/ChaCha20） | crypto/tls 默认套件已属安全集，但无显式白名单旋钮 | 小改：NegotiationConfig 加 CipherSuites 字段 |

关于硬差距 ① 的可行性：`doKCP` 已为 tls 层预留 MTU（`negotiation.go:707` 的
`mtu -= 60`），说明 KCP 流上承载 TLS 记录的通路本就在设计内，缺的是把
「先 KCP 会话、后 TLS 握手」的顺序暴露为 `NegotiationConfig` 的可配置组合（新增
叠加顺序旋钮，例如 `LayerOrder=kcp-under-tls`），并保持现有默认行为不变。

**改造清单**：迁出公共化；新增 KCP-底/TLS-上叠加组合；新增 RSA2048 口令派生
（`DeriveRSAPrivateKey`，与 ECDSA 派生同构）；新增套件白名单旋钮。pion/dtls 依赖保留
（旧组合仍可用），xmlinker 不选 dtls 组合即可满足其 ADR-0004。

### 2.3 多路复用层 → `pkg/mux`

xmlinker MUX 需求映射：MUX-01~03（yamux、OpenStream、≥256 并发流）gonc 已有
smux/yamux 双引擎（默认 smux，ADR-0004；yamux 经 `muxEngine` 可选），并发流上限是
引擎配置项。**差距仅默认值**：库消费者显式选 yamux 即可，不动 CLI 默认。

MUX-04/05（每连接独占 Stream、多客户端隔离）是编排语义——按已定决策由使用方在原语
之上自建，gonc 的 `muxListener`（把 mux 会话适配成 `net.Listener`）正是为此准备的
原语。

**改造清单**：把 `createMuxSession`/`muxListener` 从 `apps/mux.go` 拆出为公共
`pkg/mux`（净小活：会话创建参数化引擎 + listener 适配器），apps 改为调用方。

### 2.4 隧道 SOCKS5 层 → `pkg/socks5` + `pkg/acl`

按已定决策：**只导出原语，编排留本项目作参考实现**。

导出原语（来自 `socks5u.go`/`proxyserver.go`/`proxyclient.go`/`pp_listener.go`）：

- SOCKS5 帧编解码：握手（`handleSocks5Handshake`）、请求解析
  （`handleSocks5Request`，CONNECT/BIND/UDP ASSOCIATE）、响应（`sendSocks5Response`），
  ATYP IPv4/IPv6 双栈完整；
- 三命令 handler 核心逻辑（直连形态与隧道形态两种挂法）；
- UDP 中继帧（SOCKS5 UDP 头封装，`handleUDPAssociateViaTunnel`/`handleLocalUDPToTunnel`）；
- `ServeProxyOnTunnel` 的 SOCKS5/HTTP 按首字节分流；
- PROXY protocol v1/v2 剥离；
- 链式上游：`ProxyClient`/`HttpConnectClient`/`Socks5Client`（含 `CreateSocks5UDPClient`）；
- 伴生迁出 `internal/acl`（deny/allow CIDR 裁决——对应 xmlinker VPN-15 网关出站
  过滤的原语底座）。

留在 internal/apps 的编排（参考实现）：L;R 模式握手（16 字节 NUL hello + 配置行 +
`OK:<addr>;caps=…` ACK）、`GlobalPortRegistry` 端口仲裁、`globalBindManager`、DNS
UDP→TCP 旁路（`DNSForwardAddr`）、link/linkagent 生命周期、`:mux`/`:s5s` 内置应用
注册表。

**帧格式说明**：gonc 隧道流协议是行首文本 `tcp://host:port\n`/`udp://host:port\n`
+ `OK`/`ERROR` 回报，UDP 载荷再包 SOCKS5 UDP 头与 2 字节长度前缀；xmlinker §6.4
定的是 SOCKS5 式二进制头。由于隧道两端都将运行 gonc 栈（xmlinker 客户端与网关同库），
帧格式只要两侧一致即可——直接采用 gonc 文本头协议是零成本路径；若 xmlinker 坚持
二进制头，可在 `pkg/socks5` 上加一层帧策略（列为开放点，不阻塞库化）。

另有一处小偏差顺带记录：mux 本地监听对 `0.0.0.0` 强制 `tcp4`（`mux.go`，本地监听
族），库消费者需显式给 IPv6 监听地址——属编排层行为，迁出时不带入。

## 3. v4 目标包结构

module path：`github.com/threatexpert/gonc/v4`（破坏性一步到位，接受 import 路径
变更；CLI 安装目标变为 `go install …/v4/cmd/gonc@latest`）。

```
gonc/ (module github.com/threatexpert/gonc/v4)
├── cmd/gonc/            # main 薄壳（不变，指向 /v4）
├── pkg/                 # 公共 API：从此对外承诺，改动需版本化纪律
│   ├── easyp2p/         # ← internal/easyp2p：打洞核心 + SignalingSession 接缝
│   │                    #   + MQTT/Loopback 参考实现（信令可插拔）
│   ├── secure/          # ← internal/secure：TLS/DTLS/ss/dss+KCP 协商
│   │                    #   + 新增 KCP-底/TLS-上组合、RSA2048 派生、套件白名单
│   ├── netx/            # ← internal/netx：UDPSession/BoundUDPConn/RaceConn/
│   │                    #   FramedConn/conn 包装族（只依赖标准库）
│   ├── mux/             # ← apps 拆出：smux/yamux 双引擎会话原语 + muxListener
│   ├── socks5/          # ← apps 拆出：SOCKS5 编解码与 handler 原语、UDP 中继帧、
│   │                    #   SOCKS5/HTTP 分流、pp 剥离、链式上游 client
│   └── acl/             # ← internal/acl：deny/allow CIDR 裁决
├── internal/
│   ├── apps/            # 编排参考实现（L;R 握手/端口仲裁/DNS 旁路/link·linkagent/
│   │                    #   :mux/:s5s 注册表/独立 SOCKS5 服务端组装）——pkg 的第一个消费者
│   ├── cli/             # cobra 子命令树
│   └── termout/         # 终端日志/进度
└── docs/
```

依赖方向不变式：`cmd → cli → apps → pkg/*`；pkg 内部 `easyp2p → netx, secure`、
`secure → netx`、`mux → netx`、`socks5 → acl, netx`、`netx → 仅标准库`；
**禁止任何 pkg 包 import internal**（编译器天然强制）。

## 4. 迁移路径

工单册在 `.scratch/gonc-v4-library/issues/`（tracer-bullet 序列，含依赖边）：

1. **01** module 升 `/v4` + `easyp2p/secure/netx/acl` 迁 `pkg/`（机械迁移，不改行为，全量测试绿）
2. **02** 从 apps 拆 `pkg/mux` 会话原语
3. **03** 从 apps 拆 `pkg/socks5` 原语族 + proxyclient 链式上游
4. **04** secure 新增三协议能力（叠加顺序/RSA 派生/套件白名单，默认行为不变）
5. **05** 公共 API 审视、godoc 全量、接入示例落成可编译代码
6. **06** 文档收尾：architecture.md 包地图升 v4、mkdocs 导航、ADR 状态置 accepted

01 是全序列的地基；02/03/04 依赖 01 后可并行；05 汇拢 02-04；06 收尾。

## 5. xmlinker 接入示例（调用序列示意）

起步阶段 `go.mod`：

```text
require github.com/threatexpert/gonc/v4 v4.0.0
replace github.com/threatexpert/gonc/v4 => ../gonc
```

最小调用序列（基于现有符号名，v4 迁移后命名若有微调以 pkg godoc 为准）：

```go
import (
    "github.com/threatexpert/gonc/v4/pkg/easyp2p"
    "github.com/threatexpert/gonc/v4/pkg/secure"
    "github.com/threatexpert/gonc/v4/pkg/mux"
    "github.com/threatexpert/gonc/v4/pkg/socks5"
)

// 1) 信令：先用 MQTT 参考实现跑通；自有 WSS 信令就绪后按 SignalingSession
//    接缝注入自研 adapter（EasyP2PMPOptions.Signal）
opts := easyp2p.EasyP2PMPOptions{ /* Signal/LogWriter…（会话口令经入参） */ }

// 2) 打洞：内部完成 STUN 判型→加密地址交换(ECDHE)→规划器→TCP/UDP 执行器
connInfo, err := easyp2p.Easy_P2P_MPWithOptions(ctx, "udp4", sessionKey, opts)

// 3) 加密协商：TCP 直连走 tls12+；UDP 打洞成功走 KCP-底/TLS-上组合（v4 新增）
ncfg := secure.NewNegotiationConfig()
ncfg.SecureLayer = "tls12"      // 或 "tls13"
ncfg.LayerOrder = "kcp-under-tls" // v4 新增：UDP 路径 KCP 在底、TLS 在上
nconn, err := secure.DoNegotiationContext(ctx, ncfg, connInfo.Conns[0], logger)

// 4) 多路复用：显式选 yamux 引擎
sess, err := mux.NewSession(nconn, mux.Config{Engine: mux.EngineYamux})
stream, _ := sess.Open()

// 5) 数据面：SOCKS5 原语直接挂在 stream 上（CONNECT/UDP ASSOCIATE），
//    流协议/生命周期/端口仲裁等编排由 xmlinker 自建（参考 internal/apps）
```

验收口径：该序列两端打通即证明 pkg 导出面自洽；`internal/apps` 与 CLI 在 v4 上行为
与 v3 等价（回归测试）。

## 6. 风险与开放点

| 项 | 说明 | 处置 |
|---|---|---|
| ADR-0003 部分推翻 | "实现细节进 internal" 收窄为"编排与 CLI 进 internal，能力包进 pkg" | 新 ADR `docs/adr/0006` 记录权衡 |
| API 冻结负担 | `pkg/*` 从此是对外承诺，公开符号变更需遵循版本化纪律 | 工单 05 做导出面审视，宁小勿大 |
| 公共依赖显性化 | paho.mqtt、pion/dtls 成为公共 API 的直接依赖 | 两者均 MIT，许可证无碍；xmlinker 不选 dtls 组合 |
| 帧格式分叉 | gonc 文本头 vs xmlinker §6.4 二进制头 | 默认采用 gonc 协议（同库两端）；如需二进制头在 pkg/socks5 加帧策略（开放点） |
| 双仓演进 | gonc 上游修复需 xmlinker 主动升版 | 本地 replace 起步，稳定后推 tag 语义化版本 |
| 去全局化残留 | `GlobalPortRegistry`/`globalBindManager` 属编排，库消费者需自带仲裁 | 已按决策随编排留 internal，文档明示 |

## 7. 结论

gonc 的打洞核心与加密协商、传输原语、SOCKS5 编解码四层资产与 xmlinker 的 P2P+代理
需求高度重合，无架构性缺失；真正的障碍是 **internal 布局（结构性）** 与 **三处协议
行为差异（可配置化）**。按本方案升 v4 分层迁出后，xmlinker 可作为纯库消费者接入，
其自有信令/中继/VPN/三通道发现等增量全部落在其仓库侧，不反向侵入 gonc。
