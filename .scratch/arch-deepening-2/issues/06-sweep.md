# 06 · 清扫收尾 + ADR 0012

Status: done
Blocked by: 05

## 问题

第二轮扫描的顺手项集中清偿；G 票否决理由入册防第三轮再提。

## 方案（已裁定）——九项

1. `ProxyClientConfigByCommandline` 两恒空参数退役（proxyclient.go，唯一调用 constructors.go 传 "" ""）。
2. nc.go 失实注释（引用已退役注册表 Configure，ADR 0009 后按注释纪律以 bug 论）。
3. `parseMultiItems` 的 `rand.Seed` 全局突变退役。
4. `sessionRuntime.ready` 裸 bool 改原子。
5. `MuxSessionConfig` 按值嵌入 AppMuxConfig：mux.go 注释声称「端口 0 记忆」跨连接、实际不跨重连生效——按注释纪律裁决。
6. CAP_MEP_DEBUG / BIPA_DEBUG 环境变量旁路 SessionSettings——照 RoleDebug 先例抬升。
7. netx 现成 seam 补假 adapter：BoundUDPConn/ConnFromPacketConn/DialRace 无 socket 首测。
8. 零散未导出化（ParseProxyChainURL 一行别名、App_mux_main_withconfig/App_s5s_main_withconfig 零外部调用）+ gofmt nc.go glitch。
9. ADR 0011 复核结论记票注。

**ADR 0012（G 否决入册）**：AppNetcatConfig 全量重组不做。

## 验收

- [x] ①恒空参数退役（proxyProt/auth 连同死分支删除，协议恒 socks5 如实注释）
- [x] ②失实注释改写（linkagent/link 互斥由 configureP2PAppMode 分支结构性裁决）
- [x] ③rand.Seed 删除（Go 1.20+ 全局自动播种，注释记因）
- [x] ④ready → atomic.Bool（isReady()/markReady()，进度渲染协程 vs 交付协程读写）；gofmt glitch 行顺手修正
- [x] ⑤LastListenAddress 自 AppMuxConfig 下沉 MuxSessionConfig 未导出（跨连接记忆从未生效也无人消费——行为保持 + 注释如实双全；曾暗示跨连接记忆的旧注释按注释纪律修正）
- [x] ⑥两旋钮抬升 SessionSettings.DebugDisableMEPCap / DebugSuppressPunchSend（ctx 已达两消费点，环境变量读点删除；生产恒零值=现默认行为）
- [x] ⑦netx 首测：UDPConn_test 七用例（fakePacketConn 脚本化——源过滤/空闲超时/keepOpen/WriteTo 绑定/域名首包改绑/固定远端写/NameUDPAddr）+ race_conn_test 三用例（地址语言解析/TCP 竞速赢家选拔/全败报错）
- [x] ⑧ParseProxyChainURL 别名删除（调用点内联 WithLocalAddr(…, nil)）；App_mux/s5s_main_withconfig 未导出化（muxAppMainWithConfig/s5sAppMainWithConfig，含全部测试引用）
- [x] ⑨ADR 0011 复核：重启触发条件未出现（第二轮再查证 relay 单点、BoundUDPConn 重建协议仍单消费者——票 04 测试新钉了未用中继清理路径），不重开
- [x] ADR 0012 入册（docs/adr/0012-defer-appnetcatconfig-full-reorg.md）
- [x] go build / go test 全绿

## Comments

- 2026-08-25 ⑦顺带修存量 bug：parseRaceAddress 对 "host:p1?p2?p3" 只吃 p2——首分割已按 "?" 拆尽，对 parts[1] 的二次分割是死逻辑，p3 起静默丢弃（注释声称支持三端口；默认 STUN 表 "turn.cloudflare.com:53?3478" 恰好两端口侥幸未踩中）。修正为 parts[1:] 直续，三端口用例钉死。
- 2026-08-25 ⑤裁决依据：runAppConfig 跨连接复用 + MuxSessionConfig 按值拷贝 ⇒ 跨连接记忆自始未生效；字段值除 prepareLocalListener 的指针外零读取——「跨连接记忆」既无实现也无消费者，按现行为（会话内记忆）如实化，不造新行为。
- 2026-08-25 ⑥车辆选择记因：RoleDebug 先例是「决策入参」（attemptPlanInput）；CAP 旋钮作用于交换载荷构建、BIPA 作用于执行器闭包，两处宿主函数均已持 ctx，SessionSettings（本就是去全局化车辆）比 10 参签名更贴形。
- 2026-08-25 ⑦UDPConn_test 的 fake 读尽即返回 newTimeoutError——令 BoundUDPConn 的 250ms 轮询即时走空转分支，空闲超时用例毫秒级收官、全程无 socket。
- 2026-08-25 全库 gofmt -l 偏差（29 文件，主因中文全角括号注释 `//（` 缺空格）为存量风格，本战役零新增（票 03 已记因）；大规模归一属翻搅，不属清扫。
