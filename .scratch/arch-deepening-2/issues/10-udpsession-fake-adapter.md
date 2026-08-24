# 10 · UDPSession 假 adapter 无 socket 测试 + 硬编码端口清偿

Status: done
Blocked by: 09

## 问题

- 清扫票 06 的 ⑦ 三件套（BoundUDPConn/DialRace/UDPSession）只做了前两件；一洞多会话 664 行（readLoop 分发、引用计数广播、Accept 队列、近期关闭抑制、Close 语义）此前仅靠真 socket 冒烟测试覆盖。
- TestUDP1toN 绑定固定端口 8000（CI 并行冲突隐患，扫描时点名）、断言全靠 log 永不 fail、错误路径用 log.Fatalf（跳过测试清理）。

## 方案（已裁定）

- scriptedPacketConn：阻塞式脚本 PacketConn——ReadFrom 等注入通道（无超时轮询，fakePacketConn 的即时超时形态会令 readLoop 空转故另立）、Close 返回 ErrClosed 打断 readLoop、local 给具体 IP 令 dialUDP 跳过真网络探测兜底。
- 七用例裸测分发器核心语义；TestUDP1toN 端口 0 化 + Fatalf 修正（保留为真 socket 冒烟/特征化，幻影远端 5302-534 不绑定无冲突面，注释记因）。

## 验收

- [x] 1对多广播：同一远端两条虚拟连接共享入包（引用计数语义）
- [x] 按源分发：X 的包不进 Y 的连接
- [x] 被动接入：新来源包经 acceptCh 交付、首包在读缓冲
- [x] 近期关闭抑制：关闭后 10s 内的再包不触发新接入
- [x] 写直通：各连接写落共享 socket 的 WriteTo、目标为各自远端
- [x] 读超时：连接级 deadline 确定性报超时（百毫秒粒度验证）
- [x] Close 语义：打断 readLoop 不挂起、acceptCh 关闭、虚拟连接随之不可读、后续拨号 ErrClosed
- [x] TestUDP1toN 端口 0 化 + log.Fatalf → t.Fatalf
- [x] go build / go test 全绿（400 测试）

## Comments

- 2026-08-25 假 adapter 统一走 ownConn=true：ownConn=false 的 Close 依赖 SetReadDeadline(过去) 打断 readLoop，fake 的 ReadFrom 不认期限——该打断路径属真 socket 行为，由保留的 TestUDP1toN 冒烟覆盖。
- 2026-08-25 TestUDP1toN 未升级为硬断言：其价值是全链真 socket 特征化（deadline×读写×服务器回环）；确定性断言已由假 adapter 七用例承担，双轨各司其职（永绿假象由新用例消灭）。
