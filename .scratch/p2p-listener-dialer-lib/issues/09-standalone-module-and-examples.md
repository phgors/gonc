# 09 — p2p 升独立 Go module、库中立化收口与使用示例

**What to build:** ① `p2p/` 升嵌套独立 Go module（`p2p/go.mod`，module 路径原样 `github.com/threatexpert/gonc/v3/p2p`，导入零改动；根模块 require+replace 消费），依赖版本对齐根模块（x 系因依赖图最低要求小浮）；② 库中立化收口：默认服务器清单剔除 gonc 品牌设施（`mqtt.gonc.cc`/`stun.gonc.cc` 抬升 gonc 侧 `apps.GoncDefaultSessionSettings`，newSessionConfig/p2pSettings/nat-check 旗标默认三处接线、行为不变），`MQTTHelloSession` 退非导出为 `mqttHelloSession`（导出面收敛）；③ 使用示例作为库交付物：`p2p/example_test.go`（四个 godoc 示例：最小拨号/常驻监听/单发接纳/中继+日志注入）与 `p2p/examples/echo`（可运行双端回显 demo）；④ 文档：docs/p2p-library.md 模块独立与示例指引、docs/architecture.md 模块表与导语、ADR 0015 落盘。

**Blocked by:** 08 — 库边界收紧.

**Status:** done

- [x] `p2p/go.mod` 落地，`cd p2p && go build ./... && go vet ./... && go test ./...` 独立绿
- [x] 根模块 require+replace 接线，`go build ./... ./cmd/gonc` 绿（CI 构建不受影响）
- [x] 库默认清单零 gonc 品牌设施（grep 钉死），gonc 侧 `GoncDefaultSessionSettings` 注入后最终清单与升格前逐项一致
- [x] `MQTTHelloSession` 退非导出（外部零生产调用，grep 钉死）
- [x] godoc 示例随测试编译通过；`examples/echo` 双角色可运行（stdlib only，无新增依赖）
- [x] ADR 0015、docs/p2p-library.md、docs/architecture.md 同步；双模块测试全绿

> 实施备注：协议派生常量中的 "gonc" 字样（gonc-p2p-payload、mqtt-exchange-gonc-v2.2.0、gonc-psk-salt 等）经裁决保留——文档化固定算法的域分隔输入，改名是零收益的线上扰动（ADR 0015 Considered Options）。依赖上浮：x/crypto v0.53→v0.54、x/sys v0.46→v0.47（pion 依赖链最低要求，MVS 并集后根模块随之）。
