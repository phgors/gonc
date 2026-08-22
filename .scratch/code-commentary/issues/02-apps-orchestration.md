# 02 — apps 编排层注释（p2p_orchestration / constructors / registry / signal / strx）

**What to build:** P2P 编排与注册表模块：扩写模块头（L1）、补全导出 godoc（L2）；p2p_orchestration.go 是 P2P 会话生命周期中枢（模式选择、竞速调度、会合、中继准备、密码决策），复杂函数按 L3 加上游/下游/不变量三行头。

**Blocked by:** 无（与 01 无硬依赖，按序实施）

**Status:** done

- [x] 模块头 L1 扩写，导出标识符 godoc 补齐
- [x] p2p_orchestration 复杂函数 L3 三行头
- [x] go build ./... + go test ./... 全绿

## Comments

基线好于摸底预估：constructors.go（ADR-0005 新写）与 signal/strx 已覆盖良好，未动。实际工作量在 p2p_orchestration.go——dialP2P 补 L3 三行头（信令→密码决策→中继→穿透→协商全链路与"中继连接必关"不变量）、六个函数补 godoc、一条英文存量注释翻译归一；registry.go 补 builtinApps/lookupBuiltinApp 两处。
