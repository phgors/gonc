# 04 · SOCKS5 家族分家 + 端口仲裁收口

Status: done
Blocked by: 03

## 问题

- socks5u.go 2480 行混五种关注点：协议常量、BIND 监听池（globalBindManager）、隧道侧 handlers、独立服务端 handlers、完整 SOCKS5 客户端（DialTimeout 161 行）。
- GlobalPortRegistry 导出的可变全局（mux.go:30）；抢占裁决（指纹→踢旧→睡 1s→重登记）内联在协议处理器 handleLinkAgentMode（mux.go:643-717）。

## 方案（已裁定）

- 同包拆文件（apps 保持单包）：客户端 / 隧道数据面 / :s5s 服务端 / BIND 池四文件。
- 端口仲裁收成 acquire(fingerprint)/release() 深模块；GlobalPortRegistry 转未导出；处理器只问仲裁不操表。
- globalBindManager 同款处理随行。
- 特征化测试不再 reserveLoopbackPort 预占端口（仲裁可测后改走仲裁面）。

## 验收

- [x] socks5u.go 拆分完成（2480 行 → socks5proto/socks5client/socks5_tunnel/socks5bind 四文件 + 两 handler 归 proxyserver.go，原文件删除，单文件不超千行）
- [x] GlobalPortRegistry 未导出（portRegistry + portArbiter.Acquire/release，抢占裁决表驱动可裸测 portarbiter_test.go）
- [x] 特征化测试帮助护航全绿（不改断言）
- [x] go build / go test 全绿（324 passed）

## Comments

- 2026-08-24 reserveLoopbackPort 预占端口保留原样：它解决的是「挑一个 OS 空闲口」问题，与仲裁解决的「会话间抢占裁决」是两个关注点，不属于仲裁面。
- 2026-08-24 GenerateNetworkFingerprint 连同 getOutboundInterfaceIdentity/getFallbackIdentity 搬入 portarbiter.go 并未导出化（零外部调用方）。
