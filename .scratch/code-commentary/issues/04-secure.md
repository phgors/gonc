# 04 — internal/secure 注释

**What to build:** 安全协商包：negotiation.go（731 行仅 4 条 godoc，TLS/DTLS/ss/dss/KCP 套件协商决策树）、cert.go、conn.go、utils.go。协商决策分支按 L3；密码套件与字节布局处可用 L4 逐行。注释错误代价最高的包，逐条对照测试校验。

**Blocked by:** 无（按序实施）

**Status:** ready-for-agent

- [ ] negotiation.go 导出 godoc 补齐 + 协商决策树分段注释
- [ ] cert / conn / utils 补缺
- [ ] go build ./... + go test ./... 全绿

## Comments
