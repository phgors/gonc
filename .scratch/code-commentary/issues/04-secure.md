# 04 — internal/secure 注释

**What to build:** 安全协商包：negotiation.go（731 行仅 4 条 godoc，TLS/DTLS/ss/dss/KCP 套件协商决策树）、cert.go、conn.go、utils.go。协商决策分支按 L3；密码套件与字节布局处可用 L4 逐行。注释错误代价最高的包，逐条对照测试校验。

**Blocked by:** 无（按序实施）

**Status:** done

- [x] negotiation.go 导出 godoc 补齐 + 协商决策树分段注释
- [x] cert / conn / utils 补缺
- [x] go build ./... + go test ./... 全绿

## Comments

补 package 注释（原四文件均无）。negotiation.go：NegotiationConfig（21 字段全注释）/NegotiatedConn（层栈语义）两个核心结构体补全，DoNegotiationContext 加 L3 三线头（分层叠加与"失败关中间层、原始连接归还调用方"不变量），doTLS/doDTLS/doKCP 补 godoc（含 pion 握手缺陷与 KCP 帧层设计说明）；AddOnClose 英文归一。conn.go 三个加密连接类型（流式 ss/包式 dss/UDP）补 L4 级 IV 与密钥流布局注释。cert.go 五个证书函数、utils.go 四个工具补 godoc。
