---
status: accepted
---

# p2p 库升独立 Go module 并完成中立化收口

ADR 0014 起步为 repo 内顶级包，升独立 module 的触发条件写死为「出现第二个消费者」。评审裁决提前升格：08 号票已把库边界收干净（`termout` 出库、`SessionKey`/`Salt` 必填哨兵、会合主题前缀与日志器归调用方），目录已自洽——补上 `p2p/go.mod`（module 路径原样 `github.com/threatexpert/gonc/v3/p2p`，两侧导入零改动），根模块以 require+replace 消费。中立化随升格收口：默认服务器清单剔除 gonc 品牌设施（`mqtt.gonc.cc`/`stun.gonc.cc` 抬升 gonc 侧 `apps.GoncDefaultSessionSettings`，CLI 旗标默认值与会话设置行为不变）；`MQTTHelloSession` 退非导出（生产调用只剩库内 Dial，导出面收敛到门面与显式缝）；协议派生常量中的 "gonc" 字样（`gonc-p2p-payload`、`mqtt-exchange-gonc-v2.2.0`、`gonc-psk-salt` 等）保留——它们是文档化固定算法的域分隔输入，改名是无功能收益的线上扰动。使用示例作为库交付物：`p2p/example_test.go`（godoc 示例，随测试编译）与 `p2p/examples/echo`（可运行双端回显 demo）。

## Considered Options

- 等「第二个消费者」出现再升格（ADR 0014 原触发条件）——否决：边界已收干净，升格成本此刻最低（目录原样 + 一行 replace），再等只会让「库中立性」失去校验压力。
- 换独立 module 路径（如 `gonc-p2p`）——否决：独立仓库名未定，路径改动是纯扰动；保持 `gonc/v3/p2p`，将来迁出只改 module 行，正是 ADR 0014 预留的「原样迁出」路径。
- 顺带重命名协议派生常量去 gonc 字样——否决：KDF 域分隔符与主题盐是固定算法的输入，同库两侧自洽即可；改名改的是线上可观测形状，收益为零。
- go.work 工作区代替 go.mod replace——否决：replace 进版本库对 CI 与贡献者透明；go.work 属本地开发偏好，不该进库。

## Consequences

- 测试命令变双模块：根 `go test ./...` 不再覆盖 `p2p/`（嵌套模块被 `./...` 排除），须另跑 `cd p2p && go test ./...`；CI（release.yml）只构建 `./cmd/gonc`，不受影响。
- 依赖版本由 `p2p/go.mod` 自持（paho/pion/kcp/x 系），根模块 MVS 取并集；升格使 x/crypto、x/sys 有小版本上浮（依赖图最低要求，非主动升级）。
- 默认服务器清单只含中立公共设施：第三方裸用库时不会触达 gonc 品牌服务器；gonc 应用经 `GoncDefaultSessionSettings` 注入，最终清单与升格前逐项一致。
- 将来整体迁出为独立仓库：`p2p/` 目录原样搬走、改 module 路径，gonc 把 replace 换成真版本号即可。
