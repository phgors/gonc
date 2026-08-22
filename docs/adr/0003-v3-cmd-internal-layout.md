---
status: accepted
---

# 模块升级 v3，采用 cmd/ + internal/ 布局

module path 从 `github.com/threatexpert/gonc/v2` 升到 `/v3`，`main.go` 移入 `cmd/gonc/`，实现包（netx、secure、acl、misc、easyp2p 及新的 apps 分解产物）收进 `internal/` 墙内。裁剪后已无对外承诺的库消费者（gonc-gui 明确不保），版本号是给未来使用者的诚实破坏信号；internal/ 让"实现细节即公共接口"的现状（15k 行的 apps 谁都能 import）就此终止。安装目标变为 `go install …/v3/cmd/gonc@latest`。
