# 04 · 线上端口仲裁与反向隧道：测试恒走 none

Status: todo
Blocked by: 03

## 问题（报告候选 2）

mux 隧道测试写死 LinkRemoteConf:"none"——portRegistry.Acquire/prepareLocalListener/OK ACK/agent 侧 runLinkListener 整段测试死代码；仲裁器线上接线（指纹/抢占/ERROR）零执行。

## 方案

startLinkTunnelOverPipe 参数化 rConf；①反向隧道（R=s5://127.0.0.1:port，L=none——startRemoteStreamAcceptLoop 首作服务侧）②同指纹线上抢占（同进程两条 link 会话抢同一 R，第二踢第一）。

## 验收

- [ ] rConf 参数化，none 旧路径不断言改
- [ ] 反向隧道往返 + 线上抢占两场景钉死
- [ ] go build / go test 全绿
