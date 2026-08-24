# 01 · SharedListener 生命周期自治

Status: done
Blocked by: —

## 问题

- `SharedListener` 的 struct 就是 interface：`Ref`/`LastActive`/`ConnQueue`/`Port`/`BindIP` 全导出，消费者直接操作。
- proxyserver.go:707 自造 release 闭包 `atomic.AddInt32(&sl.Ref, -1)`；:760 会话协程无锁写 `sl.LastActive = time.Now()`，而 socks5bind.go:152 在 `m.mu` 持锁读同一字段——多字 `time.Time` 数据竞争。
- BIND 空闲回收（monitorLifecycle）整路径零测试：池子的行为离开调用方读不了也测不了。

## 方案（已裁定）

- `Ref`/`LastActive` 未导出，锁纪律收进 module：`Touch()`（持锁更新活跃时点）+ `Release()`（原子减引用，归零触发回收判定）。
- `handleTCPListen` 只做 Get/Accept/Release；自造 releaseSL 闭包删除。
- BIND 空闲回收路径裸测：GetOrStartListener 复用、引用归零后空闲超时回收、并发 Touch 不误收。

## 验收

- [x] SharedListener 导出字段清零（消费者只见 Port()/BindIP()/Conns()/Touch() 方法面 + release 闭包）
- [x] proxyserver.go 无任何对 sl 字段的直接写（onceReleaseSL 舞步整个删除）
- [x] 竞争消亡（多字 time.Time 裸写 → 单字原子 UnixNano；本机无 gcc 跑不了 -race，以结构消灭 + 并发 Touch 测试代偿，见 Comments）
- [x] socks5bind 裸测三场景：复用/空闲回收/活跃不误收（socks5bind_test.go）
- [x] go build / go test 全绿

## Comments

- 2026-08-25 release 契约取 `portArbiter.Acquire` 同形 `(资源, release)`：幂等闭包自带 sync.Once，每次获取恰配一次递减。幂等护栏不能住在 SharedListener 上（多消费者共享实例会互相吞递减），故随获取走。
- 2026-08-25 顺带修存量 bug：原 `net.JoinHostPort(bindIP, ":0")` 拼出 `127.0.0.1::0`——端口 0 的 BIND 请求自始监听必败，与注释「端口 0 由系统分配」冲突（注释纪律以 bug 论）。修正为 `JoinHostPort(bindIP, "0")`，端口 0 路径首次真正可走。
- 2026-08-25 本机（Windows）无 gcc，`go test -race` 编译不过；竞争以「结构消灭」论：裸写的多字 time.Time 替换为单字 atomic.Int64，无共享可变复合字。TouchKeepsAlive 用例以监控巡检×Touch 并发代偿。
- 2026-08-25 monitorLifecycle 巡检间隔自适应：min(5s, idleTimeout)——生产不变，测试注短时限时同步缩短（回收用例 ~0.3s 收官）。
- 2026-08-25 测试观察者效应记录：不能用 GetOrStartListener 轮询探测回收（每次探测都递增引用 + Touch 刷新活跃时点，永远等不到回收）；改观察 Conns 队列关闭（acceptLoop 退出的接口面信号）。
