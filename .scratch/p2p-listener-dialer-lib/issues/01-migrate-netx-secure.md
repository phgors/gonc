# 01 — p2p 基座迁移

**What to build:** `p2p/` 顶级包（`github.com/threatexpert/gonc/v3/p2p`）落成：`internal/netx` 与 `internal/secure`（安全协商层）整体迁入其中，全库 import 路径更新，所有既有测试保持绿。此票是纯 prefactor——不改任何行为，只把后续门面工作要站的地面腾出来。

**Blocked by:** None — can start immediately.

**Status:** ready-for-agent

- [ ] `p2p/` 包存在且 `internal/netx`、`internal/secure` 的能力迁入（原路径消亡，不留别名转发）
- [ ] gonc 全库 import 更新后 `go build ./...` 与 `go test ./...` 全绿
- [ ] 不改任何外部可见行为（协商语义、套件选择、旗标均不变）
- [ ] 注释纪律同步：迁移代码的 godoc 与三行头按新路径更新，全中文注释保持
