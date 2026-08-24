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

// SharedListener 代表一个持久化的监听端口，专门为BIND命令设计，它可缓存BIND端口并发连入的连接，并提供给稍后请求BIND的客户端使用
type SharedListener struct {
	Ref        int32 // 引用计数
	Listener   net.Listener
	ConnQueue  chan net.Conn // 生产者-消费者队列
	LastActive time.Time     // 最后一次被客户端“触摸”的时间
	CloseOnce  sync.Once     // 确保只关闭一次
	QuitChan   chan struct{} // 通知后台协程退出
	Port       int           // 实际监听端口
	BindIP     string        // 监听IP
}

// BindManager 管理所有活跃的监听器
type BindManager struct {
	mu        sync.Mutex
	listeners map[string]*SharedListener // Key: "IP:Port"
}

// globalBindManager 是包内跨会话的共享监听器管理器（故意共享状态，与
// GlobalPortRegistry 同族）：同一进程内并发 SOCKS5 会话按 本地IP:端口
// 复用同一条 UDP 出口监听，避免端口耗尽；仅 apps 包内可见。
var globalBindManager = &BindManager{
	listeners: make(map[string]*SharedListener),
}

// GetOrStartListener 获取或创建指定 本地IP:端口 的共享监听器并递增引用
// 计数（端口 0 由系统分配）。
func (m *BindManager) GetOrStartListener(ctx context.Context, bindIP string, reqPort int, logger *log.Logger) (*SharedListener, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := net.JoinHostPort(bindIP, strconv.Itoa(reqPort))

	// 1. 尝试查找现有的监听器 (仅当请求端口不为0时)
	if reqPort != 0 {
		if sl, exists := m.listeners[key]; exists {
			// 刷新活跃时间
			sl.LastActive = time.Now()
			atomic.AddInt32(&sl.Ref, 1)
			return sl, nil
		}
	}

	// 2. 如果没找到，或者请求端口是0，创建新的监听
	lc := net.ListenConfig{Control: netx.ControlTCP}
	addr := net.JoinHostPort(bindIP, ":0")
	if reqPort != 0 {
		addr = key
	}

	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	// 获取实际端口 (处理端口0的情况)
	realAddr := ln.Addr().(*net.TCPAddr)
	realKey := net.JoinHostPort(bindIP, strconv.Itoa(realAddr.Port))

	sl := &SharedListener{
		Ref:        1,
		Listener:   ln,
		ConnQueue:  make(chan net.Conn), // 大小为 0,
		LastActive: time.Now(),
		QuitChan:   make(chan struct{}),
		Port:       realAddr.Port,
		BindIP:     bindIP,
	}

	// 存入 Map
	m.listeners[realKey] = sl

	// 如果请求的是端口0，可能产生了一个新的key，需要确保以后能通过具体端口找到它
	// 但通常 Port 0 意味着“一次性”或“告知客户端新端口”，后续客户端会连这个新端口

	// 启动后台任务
	go sl.acceptLoop(logger)
	go sl.monitorLifecycle(m, realKey, logger)

	return sl, nil
}

// 后台接收连接循环 (生产者)
func (sl *SharedListener) acceptLoop(logger *log.Logger) {
	defer func() {
		// 退出时关闭 channel
		// 因为是无缓冲的，channel 里不可能有残留连接。
		close(sl.ConnQueue)
		sl.Listener.Close() // 确保物理监听关闭
	}()

	for {
		// 1. 阻塞等待内核的新连接
		// 如果这里阻塞太久，monitorLifecycle 会关闭 Listener，
		// 导致 Accept 返回 error，从而退出循环。
		conn, err := sl.Listener.Accept()
		if err != nil {
			select {
			case <-sl.QuitChan:
				return // 正常超时退出
			default:
				// 异常错误
				return
			}
		}

		// 2. 拿到连接了，必须递交给消费者
		// 我们利用 select 来实现“要么有人领走，要么超时关闭”
		select {
		case sl.ConnQueue <- conn:
			// 成功！有消费者（客户端 BIND 请求）拿走了连接
			// 继续循环去 Accept 下一个

		case <-sl.QuitChan:
			// 悲剧了：手里拿着个刚 Accept 的连接，但是管理器通知要关闭了
			// (比如超时时间到了，monitor 关闭了 QuitChan)
			conn.Close() // 销毁手里这个没送出去的连接
			return       // 退出协程
		}
	}
}

// 生命周期监控 (超时管理)
func (sl *SharedListener) monitorLifecycle(m *BindManager, mapKey string, logger *log.Logger) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sl.QuitChan:
			return
		case <-ticker.C:
			// 检查是否空闲超时
			if atomic.LoadInt32(&sl.Ref) == 0 && time.Since(sl.LastActive) > ListenerIdleTimeout {
				// 执行清理
				m.mu.Lock()
				// 二次确认，防止在获取锁期间被更新
				if time.Since(sl.LastActive) > ListenerIdleTimeout {
					if current, ok := m.listeners[mapKey]; ok && current == sl {
						delete(m.listeners, mapKey)
						sl.CloseOnce.Do(func() {
							close(sl.QuitChan)
							sl.Listener.Close()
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

