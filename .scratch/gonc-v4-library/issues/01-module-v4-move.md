# 01 — module 升 /v4 与能力包迁出

**What to build:** `go.mod` module 从 `github.com/threatexpert/gonc/v3` 升为 `/v4`；`internal/easyp2p`、`internal/secure`、`internal/netx`、`internal/acl` 整体迁至 `pkg/easyp2p`、`pkg/secure`、`pkg/netx`、`pkg/acl`（`git mv` 保留历史），全仓 import 路径重写（含测试与 docs 代码示例）。纯机械迁移，不改任何行为、不动符号；`internal/apps`、`internal/cli`、`internal/termout`、`cmd/gonc` 留在原位改为引用 `pkg/*`。迁移后核对依赖方向不变式：pkg 内 `easyp2p → netx, secure`、`secure → netx`、`netx → 仅标准库`，禁止 pkg 引 internal（加一条 CI 可跑的 `go list` 断言）。

**Blocked by:** 无

**Status:** ready-for-agent

- [ ] go.mod 升 /v4，`go build ./...` 全绿
- [ ] 四包 `git mv` 至 pkg/，import 全量重写
- [ ] 173 个既有测试全绿（`go test ./...`）
- [ ] pkg→internal 反向依赖断言（go list 检查）
- [ ] README/安装说明中 `go install` 路径更新为 /v4
