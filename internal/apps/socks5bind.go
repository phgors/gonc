package apps

import (
	"context"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/threatexpert/gonc/v3/internal/netx"
)


// SOCKS5 BIND 监听池：共享监听器（SharedListener）与全局管理器——同一
// 进程内并发 SOCKS5 会话按 本地IP:端口 复用监听与已接受连接队列。

// SharedListener 代表一个持久化的 BIND 共享监听端口：缓存并发连入的
// 连接供稍后的 BIND 客户端领取。生命周期自治——引用计数与活跃时点以
// 原子量内化（消灭历史上调用方裸写 LastActive 与监控协程读取之间的
// 数据竞争）；消费者只经 BindManager.GetOrStartListener 领取、Conns
// 收连接、Touch 标活跃、release 释放，不触碰任何内部字段。
type SharedListener struct {
	listener   net.Listener
	connQueue  chan net.Conn
	quitChan   chan struct{}
	closeOnce  sync.Once
	port       int
	bindIP     string
	ref        atomic.Int32  // 引用计数（BindManager 的 Acquire/release 维护）
	lastActive atomic.Int64 // UnixNano；Touch 与监控两侧原子读写
}

// Port 返回实际监听端口（端口 0 请求时为系统分配值）。
func (sl *SharedListener) Port() int { return sl.port }

// BindIP 返回监听绑定的本地 IP。
func (sl *SharedListener) BindIP() string { return sl.bindIP }

// Conns 返回来访连接队列；监听器被回收后该 channel 关闭（读取得 ok=false）。
func (sl *SharedListener) Conns() <-chan net.Conn { return sl.connQueue }

// Touch 原子刷新活跃时点（BIND 会话每领到一条来访连接后调用，
// 阻止监控协程按空闲超时回收）。
func (sl *SharedListener) Touch() { sl.lastActive.Store(time.Now().UnixNano()) }

// idleFor 距最近一次活跃的时长（监控协程判定空闲回收用）。
func (sl *SharedListener) idleFor() time.Duration {
	return time.Since(time.Unix(0, sl.lastActive.Load()))
}

// BindManager 管理所有活跃的共享监听器；idleTimeout 零值归一为
// ListenerIdleTimeout（测试可注短值裸测空闲回收路径）。
type BindManager struct {
	mu          sync.Mutex
	listeners   map[string]*SharedListener // Key: "IP:Port"
	idleTimeout time.Duration
}

// idleTimeoutOrDefault 补齐零值默认。
func (m *BindManager) idleTimeoutOrDefault() time.Duration {
	if m.idleTimeout > 0 {
		return m.idleTimeout
	}
	return ListenerIdleTimeout
}

// globalBindManager 是包内跨会话的共享监听器管理器（故意共享状态，与
// portRegistry 同族）：同一进程内并发 SOCKS5 会话按 本地IP:端口
// 复用同一条 TCP 监听，避免端口耗尽；仅 apps 包内可见。
var globalBindManager = &BindManager{
	listeners: make(map[string]*SharedListener),
}

// GetOrStartListener 获取或创建指定 本地IP:端口 的共享监听器并递增引用
// 计数（端口 0 由系统分配）。返回的 release 幂等、恰抵一次引用——与
// portArbiter.Acquire 的 (资源, release) 契约同形。
//
// 上游: proxyserver.go · handleTCPListen（SOCKS5 BIND 命令处理器）
// 下游: acceptLoop / monitorLifecycle（每监听器一对后台协程）
// 不变量: reqPort 非 0 且已有实例时必复用（计数递增）；新监听必登记
//
//	真实端口的 key 并启动后台协程
func (m *BindManager) GetOrStartListener(ctx context.Context, bindIP string, reqPort int, logger *log.Logger) (*SharedListener, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := net.JoinHostPort(bindIP, strconv.Itoa(reqPort))

	// 1. 尝试查找现有的监听器 (仅当请求端口不为0时)
	if reqPort != 0 {
		if sl, exists := m.listeners[key]; exists {
			sl.Touch()
			sl.ref.Add(1)
			return sl, m.releaseOnce(sl), nil
		}
	}

	// 2. 如果没找到，或者请求端口是0，创建新的监听
	lc := net.ListenConfig{Control: netx.ControlTCP}
	addr := net.JoinHostPort(bindIP, "0")
	if reqPort != 0 {
		addr = key
	}

	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	// 获取实际端口 (处理端口0的情况)
	realAddr := ln.Addr().(*net.TCPAddr)
	realKey := net.JoinHostPort(bindIP, strconv.Itoa(realAddr.Port))

	sl := &SharedListener{
		listener:  ln,
		connQueue: make(chan net.Conn), // 大小为 0,
		quitChan:  make(chan struct{}),
		port:      realAddr.Port,
		bindIP:    bindIP,
	}
	sl.ref.Store(1)
	sl.Touch()

	// 存入 Map
	m.listeners[realKey] = sl

	// 如果请求的是端口0，可能产生了一个新的key，需要确保以后能通过具体端口找到它
	// 但通常 Port 0 意味着“一次性”或“告知客户端新端口”，后续客户端会连这个新端口

	// 启动后台任务
	go sl.acceptLoop(logger)
	go sl.monitorLifecycle(m, realKey, logger)

	return sl, m.releaseOnce(sl), nil
}

// releaseOnce 造幂等 release 闭包：首次调用原子递减引用计数，此后为空操作。
func (m *BindManager) releaseOnce(sl *SharedListener) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			sl.ref.Add(-1)
		})
	}
}

// acceptLoop 后台接收连接循环（生产者）。
//
// 上游: GetOrStartListener 逐监听器启动
// 下游: connQueue → SharedListener.Conns → handleTCPListen（BIND 消费者）
// 不变量: 退出时 connQueue 必关闭、物理监听必关闭；无缓冲队列不留残留连接
func (sl *SharedListener) acceptLoop(logger *log.Logger) {
	defer func() {
		// 退出时关闭 channel
		// 因为是无缓冲的，channel 里不可能有残留连接。
		close(sl.connQueue)
		sl.listener.Close() // 确保物理监听关闭
	}()

	for {
		// 1. 阻塞等待内核的新连接
		// 如果这里阻塞太久，monitorLifecycle 会关闭 Listener，
		// 导致 Accept 返回 error，从而退出循环。
		conn, err := sl.listener.Accept()
		if err != nil {
			select {
			case <-sl.quitChan:
				return // 正常超时退出
			default:
				// 异常错误
				return
			}
		}

		// 2. 拿到连接了，必须递交给消费者
		// 我们利用 select 来实现“要么有人领走，要么超时关闭”
		select {
		case sl.connQueue <- conn:
			// 成功！有消费者（客户端 BIND 请求）拿走了连接
			// 继续循环去 Accept 下一个

		case <-sl.quitChan:
			// 悲剧了：手里拿着个刚 Accept 的连接，但是管理器通知要关闭了
			// (比如超时时间到了，monitor 关闭了 QuitChan)
			conn.Close() // 销毁手里这个没送出去的连接
			return       // 退出协程
		}
	}
}

// monitorLifecycle 生命周期监控（超时管理）：引用归零且空闲超时即摘除
// 并关闭监听。
//
// 上游: GetOrStartListener 逐监听器启动
// 下游: BindManager.listeners 摘除 + closeOnce 关闭 quitChan/listener
// 不变量: 摘除与关闭只在持 m.mu 二次确认后发生（防与 Touch 竞态误收）
func (sl *SharedListener) monitorLifecycle(m *BindManager, mapKey string, logger *log.Logger) {
	// 巡检间隔随空闲时限自适应：生产 5s 一次；测试注短时限时同步缩短
	tick := 5 * time.Second
	if t := m.idleTimeoutOrDefault(); t > 0 && t < tick {
		tick = t
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-sl.quitChan:
			return
		case <-ticker.C:
			// 检查是否空闲超时
			if sl.ref.Load() == 0 && sl.idleFor() > m.idleTimeoutOrDefault() {
				// 执行清理
				m.mu.Lock()
				// 二次确认，防止在获取锁期间被更新
				if sl.idleFor() > m.idleTimeoutOrDefault() {
					if current, ok := m.listeners[mapKey]; ok && current == sl {
						delete(m.listeners, mapKey)
						sl.closeOnce.Do(func() {
							close(sl.quitChan)
							sl.listener.Close()
						})
						logger.Printf("Closed idle BIND listener on %s", mapKey)
					}
				}
				m.mu.Unlock()
				return // 退出监控
			}
		}
	}
}
