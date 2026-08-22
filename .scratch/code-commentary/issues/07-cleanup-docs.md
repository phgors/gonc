# 07 — 收尾：补缺 + 架构地图 + 防腐条款

**What to build:** acl.go、lan.go、termout 补缺口（不重写）；新建 docs/architecture.md——包职责地图、分层依赖图、P2P 建连控制面时序图、SOCKS5 隧道数据面图（mermaid），进 mkdocs 导航，CONTEXT.md 不动；AGENTS.md 增加中文防腐条款：「改代码必须同步更新其注释，注释与行为冲突视为 bug」。

**Blocked by:** 01, 02, 03, 04, 05, 06（地图页需全部包注释完成后绘制）

**Status:** ready-for-agent

- [ ] acl / lan / termout 补缺口
- [ ] docs/architecture.md 四图 + mkdocs 导航
- [ ] AGENTS.md 防腐条款
- [ ] go build ./... + go test ./... 全绿

## Comments
