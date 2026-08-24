# 06 · 清扫收尾 + ADR 0012

Status: todo
Blocked by: 05

## 问题

第二轮扫描的顺手项集中清偿；G 票否决理由入册防第三轮再提。

## 方案（已裁定）——九项

1. `ProxyClientConfigByCommandline` 两恒空参数退役（proxyclient.go:267，唯一调用 constructors.go:304 传 "" ""）。
2. nc.go:749 失实注释（引用已退役注册表 Configure，ADR 0009 后按注释纪律以 bug 论）。
3. `parseMultiItems` 的 `rand.Seed` 全局突变退役（nc.go:1063）。
4. `sessionRuntime.ready` 裸 bool 改原子（跨协程读写，计数器已是原子）。
5. `MuxSessionConfig` 按值嵌入 AppMuxConfig：mux.go:37 注释声称「端口 0 记忆」跨连接、实际按值嵌入不跨重连生效——注释与行为冲突以 bug 修（改携带生效），先跑重连特征化确认意图。
6. CAP_MEP_DEBUG / BIPA_DEBUG 环境变量旁路 SessionSettings——照 RoleDebug 先例抬升入参（BIPA_DEBUG 可在执行器内禁全部发送，不可测）。
7. netx 现成 seam 补假 adapter：BoundUDPConn/UDPSession/DialRace 已收接口，写 fake PacketConn/dialer 得无 socket 测试（首测 UDPConn.go 整文件零测试现状）。
8. 零散未导出化（ParseProxyChainURL 一行别名、App_mux_main_withconfig/App_s5s_main_withconfig 零外部调用）+ gofmt nc.go:923。
9. ADR 0011 复核结论记票注（重启触发条件未出现，不重开）。

**ADR 0012（G 否决入册）**：AppNetcatConfig 全量重组不做——四态混居是真摩擦，但构造器表测试 + sessionRuntime 增量步已压在可 navigable 水位，全量重组回归面（全 CLI 旗标路径）撑不住收益。触发重议条件：新旗标族入仓。

## 验收

- [ ] 九项全落或如实记因
- [ ] ADR 0012 入册（docs/adr/0012-defer-appnetcatconfig-full-reorg.md）
- [ ] go build / go test 全绿
