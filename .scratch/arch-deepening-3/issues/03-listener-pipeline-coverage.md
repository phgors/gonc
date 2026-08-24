# 03 · 监听/拨号管线：全库最大零覆盖面

Status: done
Blocked by: 02

## 问题（报告候选 1）

runListenMode/startTCPListener/retrySocks5Bind/startUDPListener 零执行；BIND 重绑舞步零覆盖。

## 方案（纯覆盖不重塑 + 覆盖时暴露真 bug 的修复）

六场景（nc_listener_test.go）：①TCP port0 监听+协商交付 ②keepOpen 二连会话 ③ACL 拒绝 ④:s5s EnableBind 驱动 startTCPListener-over-BIND 首会话+重绑断言 ⑤UDP 解析错误 ⑥UDP 单包触发 Accept→确定性协商失败退出。

## 验收

- [x] 六场景全绿（406 测试全绿）
- [x] keepOpen 会话切换首获执行——并暴露真竞态（见下），修复后钉死
- [x] BIND 重绑舞步首获执行（会话后 socks5BindMode 分支立即重发 BIND，日志断言 ≥2 次）
- [x] 交付点 abort 轮询读修复落地（生产代码）

## Comments

- 2026-08-25 **暴露并修复真竞态**：keepOpen 会话切换时，旧会话残留的 console 读取协程阻塞在 console.Read 上，会吞掉新会话首段 stdin（每切换必丢一读）。修复：交付点输入侧包 abortableConsoleReader（200ms 轮询窗 + abort 复查；inExited→close(abort) 后残留读者 ≤1.2s 退场）。局限如实记录：console 不支持 SetReadDeadline（真实终端 stdin）时退化为旧行为——终端句柄无法抢占在途读，平台限制（errConsoleReadAborted 注释锚定）。
- 2026-08-25 测试时序：会话间隔须 ≥1.5s——交付点两侧各带 1s 排空 sleep（有意设计）+200ms 轮询窗，旧读者退场前写入必被吞。
- 2026-08-25 **BIND 第二会话未解异常（新发现，留专项）**：经代理 BIND 的 keepOpen 第二条会话，peer→服务端方向通、服务端→peer 方向静默亡（首会话双向正常、重绑正常）。需 s5s 侧 handleTCPListen 桥接拆解序列追踪定位；本票收敛为首会话+重绑断言，异常记录在案。
- 2026-08-25 BIND 测试要点：BND.ADDR 源于 :s5s 配置 ServerIP（须显式设 127.0.0.1）；端口从服务端日志解析（Listening tcp on）；**单拨定约**——重试拨号会往 BIND 接受队列塞陈旧连接毒化会话配对。
- 2026-08-25 ss/ECDHE 层为真握手（非零开销直通）；对端 negotiate 与管线协商并行成对完成。
