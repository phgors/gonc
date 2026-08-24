---
status: accepted
---

# 传输层 mux 形态退役（多路复用归一至链路隧道）

gonc 的多路复用长成过两条路径：nc 数据面的传输层 mux 形态（`handleMuxConnection`，把协商连接整条交给 smux，客户端侧本地监听逐连接开流、服务端侧逐流桥接 stdio）与 `:mux` 内置应用的链路隧道（link/linkagent，`spawnBuiltinApp` 接管 IO 后自建 smux 会话，每条流对应一个本地入口连接）。定位收敛裁决：前者移除——三个触发面已全部失效（`muxLocalPort` 的唯一赋值来源 `-mux-l` 旗标已随旧参数管线退役（ADR 0005），全库无赋值点；`MuxTunnel` 库选项注释称"供库内调用方"但无任何调用方置 true；hello 载荷 `mux=1` 只在恒假的 `isLocalMuxMode` 下设置，当前代码从不发送），零测试覆盖，且服务端形态多流共写同一 stdio 的语义撑不住真正的多路复用；后者保留——`--link`/`--linkagent` 的 SOCKS5 隧道是核心定位，多路复用的正确形态长在这里。仅自用、无外部用户，不留 deprecation 窗口。

## Considered Options

- 维持现状——否决：一个函数簇（`handleMuxConnection`/`handleMuxChannelConnection`/`runMuxLocalListener`）加六个配置字段的分发面，服务于一条不可达路径；且 `docs/architecture.md` 建连时序图声称 link/linkagent 走此路径，注释与代码行为冲突按 bug 论。
- 只留 `MuxTunnel` 库入口、删其余触发面——否决：无人使用、无测试的库入口是假设性 seam，与 v3 收窄入口面的方向相悖；将来真需要可从 git 历史找回。

## Consequences

- `--link`/`--linkagent` 链路隧道不受影响：走 `:mux` 内置应用自建 smux 会话，`createMuxSession`/`openMuxStream`/`newMuxListener`/`newStreamWrapper` 底层助手保留，ADR 0004（smux 单引擎）继续有效。
- 放弃与带 `-mux-l` 的旧版对端互操作：hello `mux=1` 不再被识别，旧对端的 mux 会话退化为不可用的 stdio 桥接；沿用 ADR 0006 仅自用、无外部用户的口径。
- 执行移除时连带：`handleConnection`/`handleP2PConnection` 的 mux 分发分支收直，`isEnabledMuxMode`/`isLocalMuxMode` 谓词删除，`firstInit` 的本地 mux 监听死分支删除，`P2POptions.MuxTunnel` 字段删除，`docs/architecture.md` 时序图的 mux 分支修正；CONTEXT.md「mux（多路复用）」词条保留（描述会话层概念，随 `:mux` 存续）。
- 移除的执行时点未定，另行开工；本 ADR 仅锁定决策。
