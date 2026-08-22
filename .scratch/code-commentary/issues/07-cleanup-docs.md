# 07 — 收尾：补缺 + 架构地图 + 防腐条款

**What to build:** acl.go、lan.go、termout 补缺口（不重写）；新建 docs/architecture.md——包职责地图、分层依赖图、P2P 建连控制面时序图、SOCKS5 隧道数据面图（mermaid），进 mkdocs 导航，CONTEXT.md 不动；AGENTS.md 增加中文防腐条款：「改代码必须同步更新其注释，注释与行为冲突视为 bug」。

**Blocked by:** 01, 02, 03, 04, 05, 06（地图页需全部包注释完成后绘制）

**Status:** done

- [x] acl / lan / termout 补缺口
- [x] docs/architecture.md 四图 + mkdocs 导航
- [x] AGENTS.md 防腐条款
- [x] go build ./... + go test ./... 全绿

## Comments

acl.go 仅 3 处英文存量翻译归一（endpointAllowlist 设计约束、ShouldDenyOutbound 家族），lan.go 已在 03 批完成，termout 零缺口。docs/architecture.md：包职责地图（8 包 + 关键文件索引）、分层依赖图（mermaid）、P2P 建连控制面时序图（会合/中继/地址交换/规划器循环/协商全链路）、SOCKS5 隧道数据面图（流协议、端口仲裁、pp=v2、DNS 旁路四个要点）；挂入 mkdocs「架构总览」导航位。AGENTS.md 追加中文注释纪律条款（同步更新、godoc 硬线、三行头锚定、规范指针）。
