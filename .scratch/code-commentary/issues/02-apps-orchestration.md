# 02 — apps 编排层注释（p2p_orchestration / constructors / registry / signal / strx）

**What to build:** P2P 编排与注册表模块：扩写模块头（L1）、补全导出 godoc（L2）；p2p_orchestration.go 是 P2P 会话生命周期中枢（模式选择、竞速调度、会合、中继准备、密码决策），复杂函数按 L3 加上游/下游/不变量三行头。

**Blocked by:** 无（与 01 无硬依赖，按序实施）

**Status:** ready-for-agent

- [ ] 模块头 L1 扩写，导出标识符 godoc 补齐
- [ ] p2p_orchestration 复杂函数 L3 三行头
- [ ] go build ./... + go test ./... 全绿

## Comments
