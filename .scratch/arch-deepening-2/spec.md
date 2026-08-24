# arch-deepening-2 · 架构深化战役（第二轮）

Status: done
Completed: 2026-08-25（十二票收官：六主票 + F 票补做 + KeepOpen 循环测试 + 解包链/配置契约/文档同步 + UDPSession 假 adapter + 鸡毛清偿 + 透传删除/重入契约入册，ADR 0012 入册，gofmt 全库归一；400 测试全绿）
Created: 2026-08-25（架构复查报告 architecture-review-20260825-010641.html，七候选：A/B/C 采纳 Strong，D/E 采纳 Worth exploring，F/G 否决——F 后经用户推翻于票 07 补做）

## 目标

第二轮扫描定位的深化机会按依赖顺序落地。词汇表用 /codebase-design（module/interface/depth/seam/adapter/leverage/locality），
领域语言用 CONTEXT.md。ADR-0005~0011 已裁面不复诉（本轮全部复核无冲突）。

## 已锁定的共识（grilling 两轮全推荐通过）

1. **顺序**：01 SharedListener 生命周期（真竞争 bug 优先）→ 02 SOCKS5 UDP 编解码收编 → 03 候选代数归家 → 04 会合信令 seam 贯通（03 先腾 p2p.go 再动同文件会合区）→ 05 termout 进度协议 → 06 清扫收尾。每票独立提交、全绿收官。
2. **01（C 票）**：`SharedListener` 全收——`Ref`/`LastActive`/`ConnQueue` 字段未导出，对外 `Accept`（内含 Touch）+ `Release()`；消费者只 Get/Accept/Release；消灭 proxyserver.go:760 无锁写 LastActive vs socks5bind.go:152 持锁读的数据竞争；BIND 空闲回收路径首次可裸测。
3. **02（A 票）**：SOCKS5 UDP 报头 parse/build + 2 字节长度前缀成帧两件套沉进 socks5proto.go 未导出函数族；**搬家不改行为**——parse 只返回（报头字段、数据段偏移、err），截断/丢弃语义留各调用点（client 按 PacketConn 截断、服务侧静默丢弃）；三方言先特征化钉死再动。
4. **03（D 票）**：候选代数（buildBaseP2PCandidates/selectLANProbeCandidate/sortP2PAddressInfos/角色矩阵）搬进 p2p_planner.go；7 个导出符号（PlanSession/SessionPlan/…，零外部消费者且引用未导出类型）未导出化；lan_probe.go 不动。随行：MultipathEnabled 死旋钮退役、RelayUsed/RelayMode 近义对合一。
5. **04（B 票）**：会合入口 `MqttWaitSession`/`MQTTHelloSession` 加可选 `signal SignalingSession` 参数，镜像 `EasyP2PMPOptions.Signal` 既有契约（nil 自建 MQTT 自负责关闭；非 nil 归调用方）；apps `P2PSessionOptions` 加同名字段贯通；协议逻辑仍单源于 easyp2p。验收 = 回环特征化测试从 `p2pSecureNegotiation` 半程切入扩为 dialP2P 全链（重试、中继回退排序、未用中继清理进程内可驱动）。CONTEXT.md 随票入册「会合（rendezvous）」词条。
6. **05（E 票）**：termout 出 `Progressf` 方法——`\r` 约定、节流、擦除补空唯一归属 termout；apps 定义自己的窄 interface 消费；constructors.go 两处 type-assert 收编为 termout 助手（复用不重包 + Enable）；补 termout 整包首个测试。
7. **06（清扫票）**：九项①恒空参数退役②nc.go:749 失实注释③rand.Seed④ready 裸 bool 改原子⑤MuxSessionConfig 值嵌入（mux.go:37 注释声称端口记忆跨连接、实际不跨重连，按注释纪律以 bug 修，先跑重连特征化确认意图）⑥CAP_MEP_DEBUG/BIPA_DEBUG 照 RoleDebug 先例抬升入参⑦netx 现成 seam 补假 adapter⑧零散未导出化 + gofmt⑨ADR 0011 复核结论记票注。**F 票（acl 探针出仓）不做**：理由是优先级而非不变事实，不落 ADR，随 SOCKS5 家族下次触及顺势做。**G 票（AppNetcatConfig 全量重组）不重开，落 ADR 0012**。
8. **ADR 纪律**：仅 G 否决落 ADR 0012（B 是镜像既有契约的自然贯通，不落；C/A/D/E 机械化深化，不落）。

## 依赖边

02..06 依序（03 先于 04 是同文件冲突规避；06 收尾兼清扫）。
