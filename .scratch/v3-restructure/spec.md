# Spec · gonc v3 彻底重构与功能收缩

Status: ready-for-agent
Created: 2026-08-22
ADRs: [0001](../../docs/adr/0001-scope-p2p-socks5-natcheck.md) · [0002](../../docs/adr/0002-cobra-cli.md) · [0003](../../docs/adr/0003-v3-cmd-internal-layout.md) · [0004](../../docs/adr/0004-single-mux-engine-smux.md)

## Problem Statement

gonc 当前是 34k 行的"瑞士军刀"：单一 3,914 行的调度文件承载 34 种命令形态，一个 113 字段配置结构注册 104 个 CLI 旗标；P2P 核心挤在两个 500+ 行的巨型函数里，历史修复 80% 都在为此付局部性税；13+ 个跨包可变全局量使并行测试与多会话嵌入不可能。读代码费劲、二次开发无从下手。同时大量功能（原版 netcat、文件共享、远程 shell、透明代理、桥接轮换）已不是产品方向，却持续增加理解与维护负担。

## Solution

把 gonc 收缩为最小内核并彻底重构：只保留 **P2P 会话**（含 LAN 发现、中继回退）、**SOCKS5 全部三种形态**（独立服务/客户端、隧道内 SOCKS5、linkagent）、**NAT 检测**子命令。CLI 换 cobra 子命令结构，模块升 v3、实现包收进 internal/ 墙。nc.go 按注册表 + 专属编排模块分解，跨包全局量收进每会话配置，easyp2p 按尝试执行器 + 信令 seam + 竞速所有权回收深化。每批改造独立验收、测试全绿。

## User Stories

**P2P 会话**
1. As a gonc 用户, I want 用一条命令以会话密钥与对端建立 P2P 会话, so that 无公网 IP 也能互连。
2. As a gonc 用户, I want 双方自动选择 NAT 穿透策略（UDP/TCP、角色、回合）, so that 不需要理解穿透细节。
3. As a gonc 用户, I want 同网段时自动走 LAN 发现直连, so that 延迟最低且不消耗公网流量。
4. As a gonc 用户, I want 穿透失败时自动经 `-x`/`-x2` 指定的 SOCKS5 中继回退, so that 恶劣网络下仍可连通。
5. As a gonc 用户, I want P2P 会话默认启用 KCP+TLS 加速与加密, so that 不加旗标也是安全高性能的。
6. As a gonc 用户, I want 自定义密码套件（PSK/ECDHE、TLS/DTLS/ss/dss）, so that 按合规或性能需求取舍。
7. As a gonc 用户, I want 指定 MQTT broker 与 STUN 服务器列表, so that 在受限环境自建信令。
8. As a gonc 用户, I want 一侧等待、一侧发起（mqtt-wait 形态）, so that 无法同时在线的双方仍能会合。
9. As a gonc 用户, I want 会话状态（阶段、候选、LAN/NAT 路径）实时可见, so that 连不上时能自诊。
10. As a gonc 用户, I want Ctrl-C 时两端干净收尾（连接关闭、子资源释放）, so that 不留僵尸进程与半开连接。

**SOCKS5**
11. As a gonc 用户, I want 启动独立 SOCKS5 服务端（用户名/密码鉴权、ACL）, so that 任何 SOCKS5 客户端可用我作出网口。
12. As a gonc 用户, I want 启动 SOCKS5 客户端经指定代理出网, so that 代理链可编程组合。
13. As a gonc 用户, I want SOCKS5 的 UDP ASSOCIATE 与 DNS 转发可用, so that UDP 应用与域名解析也走代理。
14. As a gonc 用户, I want 在 P2P 会话上开本地 SOCKS5 入口（链路隧道）, so that 浏览器等普通应用直接享用 P2P 链路。
15. As a gonc 用户, I want linkagent 常驻端接受多路复化流作为对端出口, so that 内网机器经我一跳出网。
16. As a gonc 用户, I want 隧道内 SOCKS5 也受 ACL 约束, so that 出网行为可控。
17. As a gonc 用户, I want 多条流复用一条加密连接（smux）, so that 避免每流一次穿透/握手。

**NAT 检测**
18. As a gonc 用户, I want 一条命令探测各网卡出口的公网映射与 NAT 类型, so that 连通失败时先分清是哪侧网络的问题。

**CLI 体验**
19. As a gonc 用户, I want `p2p`、`socks5 server|client`、`nat-check` 三个子命令覆盖全部保留功能, so that `--help` 即是完整说明书。
20. As a gonc 用户, I want 每个子命令的旗标按用途分组且有示例, so that 不用翻文档就会用。
21. As a gonc 用户, I want 新旧命令映射表随发布说明提供, so that 我的脚本可一次性迁移。

**安装与构建**
22. As a gonc 用户, I want `go install …/v3/cmd/gonc@latest` 一步安装, so that 不需要 clone 仓库。
23. As a 维护者, I want release 流水线与本地构建脚本指向新的 cmd 路径且无坏味道, so that 构建可复现。

**维护者与二次开发**
24. As a 维护者, I want 实现包全部收进 internal/, so that 重构不再欠外部消费者。
25. As a 维护者, I want 新增一个内置应用 = 一个文件 + 一行注册, so that 扩展成本恒定。
26. As a 维护者, I want P2P 编排（模式选择、竞速、状态上报）集中在一个模块, so that 修 P2P bug 不再跨四段代码跳。
27. As a 维护者, I want 每会话配置取代跨包全局量, so that 并行测试与未来多会话共存成为可能。
28. As a 维护者, I want 穿透策略是数据、尝试是执行器, so that LAN/重试/角色同步类修复各落一处。
29. As a 维护者, I want 信令有双 adapter（真 MQTT + 内存回环）, so that 回合同步与协商失败路径可注入测试。
30. As a 维护者, I want "多候选竞速、先验证者胜"的所有权在 P2P 库内部, so that 调用方不再反推库的握手相位。
31. As a 维护者, I want 两端候选/回合收敛逻辑是一个纯函数, so that 角色失配类 bug 获得单一修复点。
32. As a 维护者, I want 全部保留行为有特征化测试护航后再动刀, so that 重构回归当场暴露。
33. As a 维护者, I want 文档（mkdocs）在新 CLI 定型后重写, so that 文档不跟随中间态返工。

## Implementation Decisions

- **实施批次**（每批独立验收、测试全绿）：① 裁剪 → ② 骨架（v3 + cmd/ + internal/）→ ③ cobra CLI → ④ 调度分解（注册表 + P2P 编排模块）→ ⑤ 去全局化 + misc 分拆 + 安全协商接口收紧 → ⑥ easyp2p 深化（尝试执行器 → 信令 seam → 竞速所有权 → 候选规划器）。
- **裁剪范围**（批次①）：删除原版 netcat 的 CLI 面与专属实现（直连 dial/listen/扫描、`-e` 外部命令执行、`:service` 远程调用、daemonize）；远程 shell 与 pty 全家；透明代理/魔法IP/MagicDNS 整族（链路隧道收窄为纯本地 SOCKS5 监听）；端口转发；KCP 桥与端口轮换；HTTP 文件共享整族（包、内置应用、下载模块、`-sendfile`/`-writefile`）；GUI/移动端嵌入层整包。共享机制（listen/dial、安全协商、TLS 证书、拷贝循环、acl）保留为内部实现。P2P 等待路径中桥接的 hello 白名回调一并摘除。
- **保留清单**：`-kcp`（协商层 KCP 传输）、`-x`/`-x2`（代理与中继回退）、ACL（SOCKS5 路径依赖其解析）、UDP over SOCKS5 与 DNS 转发、mqtt-wait 会合形态、状态上报。
- **CLI**（批次③）：cobra 子命令树 `p2p`（链路隧道/linkagent 为其旗标）、`socks5 server`、`socks5 client`、`nat-check`；netcat 参数重排层随 flag 一起退役；无兼容层。
- **布局**（批次②）：module 升 `/v3`；唯一 main 入口在 `cmd/gonc`；netx/secure/acl/misc/easyp2p 及 apps 分解产物进 `internal/`。
- **多路复用**：定于 smux 单引擎，yamux 分支删除。
- **调度分解**（批次④）：内置应用注册表（`:mux`/`:s5s`/`:s5c` 三席）驱动分发、预初始化与帮助；P2P 编排收敛为"小选项结构进、协商连接出、进度走回调 sink"的专属模块。
- **去全局化**（批次⑤）：CLI 旗标解析值复制进每会话配置；桥接类特性已裁剪，其运行期改写全局量的路径随之消失；DNS 覆盖不再进程级替换默认解析器；跨会话端口预占注册表保留为唯一的故意全局量。misc 按主题（终端输出 / pty 归入裁剪 / conn 包装归 netx / 字符串工具就近）归位；stdio 适配器退役，入口直接给 `net.Conn`。安全协商的 5 个全局旋钮降为默认值常量、在构造时快照进配置；挂在协商连接上的信令载荷字段移回 P2P 编排层。
- **easyp2p 深化**（批次⑥）：① 穿透尝试执行器——策略（角色/路由/TTL/端口模式/重试节奏）作为数据先行决策，UDP/TCP 只保留各自打洞机制，"返回连接前重查父上下文"收敛到一处；② 信令 seam——订阅/发布/带因等待的窄接口，真 MQTT 与内存回环两个 adapter；③ 竞速所有权——"N 条候选路径、首条验证连接胜、败者带因取消"移入库内，阶段标记钩子与调用方侧的握手边界谓词删除；④ 候选规划器——两端收敛于同一（候选、回合、角色）三元组的决胜逻辑成为单一纯函数。
- **文档与发布**（收尾）：mkdocs 站点按新 CLI 重写；拖拽脚本与发布流水线更新；Win7 构建脚本保留并在收尾验证。

## Testing Decisions

- **只测外部行为**：测试穿过模块 interface（子命令 → 配置、`net.Conn` seam、信令 seam、纯函数规划器），不测实现细节；重构中测试保持不红是硬约束。
- **先护后拆**：批次① 动刀前，先为 SOCKS5 服务端/客户端与隧道内 SOCKS5 补特征化测试（内存管道对打，不依赖真实网络）；P2P 沿用现有回环配对穿透测试（无 MQTT、无公网）作为全程护航网。
- **信令 seam 的两个 adapter 即测试面**：内存回环 adapter 让回合同步、caps 协商、交换失败路径获得确定性注入；真实 MQTT adapter 只需冒烟。
- **每票 TDD**：新行为（注册表、规划器、cobra 解析）红绿循环先行；解析层测试沿用现有"配置解析返回错误而非退出"的先例。
- **回归基线**：每批次收尾跑全量测试 + `-race`（去全局化完成后 race 才有意义，作为该批验收项）。

## Out of Scope

- gonc-gui 及 Android 端的任何兼容或迁移（明确不保，见 ADR-0001）。
- 嵌入层（goncembed/mobilegonc）的替代品——将来若需要 GUI，按新架构重新设计。
- 被裁功能的行为保留、特性开关、灰度切换。
- yamux 引擎的保留或性能对比实验（ADR-0004 已定）。
- mkdocs 文档重写之外的官网/下载页变更。

## Further Notes

- 桥接 hello 白名回调在 P2P 等待路径的摘除是裁剪批次里唯一需要"缝合"而非纯删除的点。
- 候选规划器（批次⑥之④）依赖尝试执行器先落地，是整条链路的最后一刀。
- 链路隧道收窄后，`s5://`/端口两种本地监听形态保留，`x://` 透明代理形态随魔法IP 一起消失——这会让少数用第三方 tun2socks 组合的桌面用户失去该能力，已在裁剪决策中接受。
