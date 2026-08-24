# 06 · AppNetcatConfig 增量步：运行期状态出仓 + stdio 注入

Status: done
Blocked by: 05

## 问题

- 52 字段 god-struct 混居构造器输出 / 运行期状态（sessionReady、goroutine 计数）/ spawn 槽位；stunSrv 在 firstInit 前后含义不同。
- 交付点 handleNegotiatedConnection（nc.go:997-1118，122 行）直查 os.Stdin.Stat()、成对 1s sleep——零测试，不可进程内驱动。

## 方案（已裁定·增量）

- 只做增量步：运行期状态抽出为独立模块；交付点 stdio 依赖注入化（os.Stdin/os.Stdout 经参数或接口进入）。
- 用注入面写交付点测试（net.Pipe 驱动替身 IO）。
- 52 字段全量重组**不做**；`runAppConfig any` 不动（ADR-0009）。

## 验收

- [x] 运行期状态字段出仓（sessionRuntime：ready/inflight/stdin 探针；死字段 callback_OnConnectionDestroy 全库无赋值点，随出仓删除）
- [x] 交付点无 os.Stdin 直查，stdio 可注入（stdinCharDevice 探针，生产查 os.Stdin、测试注入）
- [x] 交付点测试落地（nc_delivery_test：net.Pipe + ss 套件协商连接，双向互传 + 就绪/计数断言）
- [x] go build / go test 全绿（327 passed）
