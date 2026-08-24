package apps

// 会话运行期状态模块：从 AppNetcatConfig 出仓的可变运行态——就绪旗标、
// 在途连接计数与 stdin 形态探针。配置自构造后只读，运行态全部集中于此
// （arch-deepening 票 06 增量步）；探针可注入，交付点因此可进程内驱动。

import (
	"os"
	"sync/atomic"
)

// sessionRuntime 一次会话的运行期状态（与构造期配置分离）。
type sessionRuntime struct {
	ready               atomic.Bool // 首连接就绪旗标（进度渲染协程读、交付协程写，故原子）
	inflightConnections int32       // 在途连接计数（进度显示用）

	// stdinCharDevice 覆盖「stdin 是否交互终端」的判定：生产为 nil
	// （查 os.Stdin），测试注入固定值——交付点不再直查进程全局。
	stdinCharDevice func() bool
}

// stdinIsCharDevice 判定 stdin 是否交互终端（字符设备）。
func (r *sessionRuntime) stdinIsCharDevice() bool {
	if r.stdinCharDevice != nil {
		return r.stdinCharDevice()
	}
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// connectionCount 原子读在途连接计数。
func (r *sessionRuntime) connectionCount() int32 {
	return atomic.LoadInt32(&r.inflightConnections)
}

// enterConnection 在途连接 +1（交付点进入）。
func (r *sessionRuntime) enterConnection() {
	atomic.AddInt32(&r.inflightConnections, 1)
}

// exitConnection 在途连接 -1（交付点退出）。
func (r *sessionRuntime) exitConnection() {
	atomic.AddInt32(&r.inflightConnections, -1)
}

// isReady 原子读首连接就绪旗标。
func (r *sessionRuntime) isReady() bool {
	return r.ready.Load()
}

// markReady 标记首连接就绪。
func (r *sessionRuntime) markReady() {
	r.ready.Store(true)
}
