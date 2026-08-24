# 04 · 线上端口仲裁与反向隧道：测试恒走 none

Status: done
Blocked by: 03

## 问题（报告候选 2）

mux 隧道测试写死 LinkRemoteConf:"none"——portRegistry.Acquire/prepareLocalListener/OK ACK/agent 侧 runLinkListener 整段测试死代码；仲裁器线上接线（指纹/抢占/ERROR）零执行。

## 方案

startLinkTunnelOverPipeEx（rConf 参数化 + wrapAgent 扩展点，原 helper 保持签名薄包）；两用例：①反向隧道（L=none、R=s5——agent 经仲裁开监听、link 侧 startRemoteStreamAcceptLoop 首作服务侧、SOCKS5 全程往返）②同指纹线上抢占（同进程两条 link 会话同 R，第二踢第一：旧 agent 会话退出信号 + 端口接管后照常服务）。

## 验收

- [x] rConf 参数化，四条旧用例不断言改全绿
- [x] 反向隧道 SOCKS5 CONNECT 往返钉死（agent 监听+仲裁+runLinkListener 首获执行）
- [x] 线上抢占钉死：notifyOnCloseConn 观测旧会话退出、新会话接管端口继续服务——仲裁器存在的本意场景首次执行
- [x] go build / go test 全绿

## Comments

- 2026-08-25 排障实录（helper 自身 bug，非生产）：`fmt.Sprintf("none", port)` 产出 `"none%!(EXTRA int=…)"`——fmt 对无动词格式串也追加 EXTRA 标记，agent 侧 parseLinkConfig 即拒。修法：lConf 含 `%` 才做端口代入（注释记因）。二分定位法：内联复刻通过/函数化失败 → 逐项靠拢二分 → Sprintf 行命中 → 值断言坐实。
- 2026-08-25 L=none 时入口探针跳过（就绪探针由 R 地址承担）；peer_active=peer 端 L 是否活监听的信号、owner=指纹随 R≠none 追加——两参数经本票首次被线上执行。
