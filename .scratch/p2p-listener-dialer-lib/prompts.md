# 每票开工提示词（逐票复制粘贴到新会话）

> 用法：按 01→02→(03∥04)→05→06→07 顺序，每次开新会话粘贴对应段落。
> 通用要求已写进每段，无需附加其他上下文。

---

## 票 01 — p2p 基座迁移

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md（注释纪律）、docs/adr/0014-p2p-listener-dialer-library.md 与 .scratch/p2p-listener-dialer-lib/issues/01-migrate-netx-secure.md，然后实现该票：新建顶级包 p2p/（github.com/threatexpert/gonc/v3/p2p），把 internal/netx 与 internal/secure 整体迁入，全库 import 更新，原路径消亡不留别名。纯 prefactor，不改任何行为。用 /implement 流程（内部 TDD），收尾跑 /code-review，全库 go test ./... 绿后按仓库既有提交信息风格（中文、票号前缀）提交。
```

## 票 02 — 门面 tracer 弹

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、.scratch/p2p-listener-dialer-lib/spec.md 与 issues/02-listen-dial-facade-tracer.md（票 01 已完成：netx/secure 已在 p2p/ 内）。实现该票：p2p.Listen/p2p.Dial 门面、Listener.Accept 阻塞返回内嵌 net.Conn 且带 tid 元数据的 p2p.Conn，Accept/Dial 返回前完成安全协商；打洞执行器、hello 会合、接纳器收进 p2p/。唯一测试缝是门面本身：NewSignal 注入回环信令，黑盒测两端写一行回显，不打进库内部。用 /implement 流程，收尾 /code-review，全库测试绿后提交。
```

## 票 03 — Options 与事件回调

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、spec.md 与 issues/03-options-and-events.md（票 02 已完成：门面与 p2p.Conn 已可用）。实现该票：Options 全套（会话密钥/salt 默认可覆盖、并发接纳上限默认 16、协商套件透出）、四个可选事件回调 OnListenReady/OnAdmit/OnAdmitDone/OnPeerConnected（nil 不触发）、单发接纳=宿主 Accept 后自行 Close（库不自动关闭）；派生算法固定并文档化。测试钉住默认值与事件时机。用 /implement 流程，收尾 /code-review，全库测试绿后提交。
```

## 票 04 — RelayDialer 通用缝（可与票 03 并行）

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、spec.md 与 issues/04-relay-dialer-seam.md（票 02 已完成；票 03 可能并行进行中，若与 Options 冲突以先合入者为准）。实现该票：库内定义通用 RelayDialer/RelayPacketConn 接口（命名与注释不得出现 SOCKS5 字样，为 TURN/ICE 预留），穿透失败回退经此缝消费中继；SOCKS5 中继客户端移到 gonc 侧作适配器。用内存假中继测试钉住缝契约。用 /implement 流程，收尾 /code-review，全库测试绿后提交。
```

## 票 05 — gonc 呼叫侧切换

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、spec.md 与 issues/05-gonc-caller-switch.md（票 03、04 已完成）。实现该票：gonc 编排层呼叫侧改走 p2p.Dial，apps 层不再 import 打洞/会合内部件；SOCKS5 经 RelayDialer 适配器注入，--relay-fallback 行为不变；CLI 旗标与用户可见输出不变。用 /implement 流程，收尾 /code-review，全库测试绿后提交。
```

## 票 06 — gonc 等待侧切换与旧包删除

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、spec.md 与 issues/06-gonc-listener-switch-and-delete-old.md，以及 docs/adr/0013（等待侧语义基线：无冷却窗口、并发接纳）（票 05 已完成）。实现该票：等待侧两形态（裸 --wait 单发=Accept 一次后宿主 Close；linkagent=循环 Accept 至 ctx 取消）改走 p2p.Listen；四事件回调接 termout 进度呈现；然后删除 internal/easyp2p 整包，无残留 import；--linkagent-concurrency 仍接并发上限默认 16。用 /implement 流程，收尾 /code-review，全库 go test ./... 绿后提交。
```

## 票 07 — 压测与库开发文档

```
在仓库 E:\project\xmlinker\dev\go\gonc、分支 p2p-listener-dialer-lib 上工作。先读 AGENTS.md、docs/adr/0014、spec.md 与 issues/07-stress-and-library-docs.md（票 06 已完成，旧包已删）。实现该票：① 并发接纳压测抬到新门面（8 对端同窗并发、含旧形态混入与套件对齐、1 秒内 8/8、不断言精确耗时，参照旧 TestRunP2PSessionParallelAdmissionStress 形态）；② 库开发文档落盘 docs/：API 参考（门面/Conn/Options/事件/RelayDialer）、使用指南（Listen 侧与 Dial 侧最小示例、单发与常驻写法）、Options 默认值表、事件时序与错误语义，示例须与测试同构可运行；同步 docs/architecture.md 模块表与图。用 /implement 流程，收尾 /code-review，全库测试绿后提交。
```
