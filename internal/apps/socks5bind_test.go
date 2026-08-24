package apps

import (
	"context"
	"io"
	"log"
	"testing"
	"time"
)

// newTestBindManager 造独立管理器：闲置超时可注短值，不碰全局
// globalBindManager；logger 落 io.Discard 保持测试输出干净。
func newTestBindManager(idle time.Duration) *BindManager {
	return &BindManager{
		listeners:   make(map[string]*SharedListener),
		idleTimeout: idle,
	}
}

func testBindLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

// awaitRebindReclaim 等待旧实例被空闲回收（观察接口面信号：acceptLoop
// 退出时关闭 Conns 队列——注意不能用 GetOrStartListener 轮询探测，
// 那会递增引用并 Touch 刷新活跃时点，永远等不到回收），再验证同端口
// 重建出新实例。超时 fail。
func awaitRebindReclaim(t *testing.T, m *BindManager, bindIP string, port int, old *SharedListener) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		reclaimed := false
		select {
		case _, ok := <-old.Conns():
			reclaimed = !ok // 队列关闭 = 回收已执行
		default:
		}
		if reclaimed {
			slNew, releaseNew, err := m.GetOrStartListener(context.Background(), bindIP, port, testBindLogger())
			if err != nil {
				t.Fatalf("回收后同端口重建失败: %v", err)
			}
			different := slNew != old
			releaseNew()
			if !different {
				t.Fatalf("回收后同端口应重建新实例（%p == %p）", slNew, old)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("预期时间内未观察到空闲回收（%s:%d 队列未关闭）", bindIP, port)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestBindListenerReuse 同端口二次获取必复用同实例；release 幂等
// （多调一次不得把计数减穿触发误回收，长闲置时限下实例存活即为证）。
func TestBindListenerReuse(t *testing.T) {
	m := newTestBindManager(time.Hour)
	ctx := context.Background()

	sl1, release1, err := m.GetOrStartListener(ctx, "127.0.0.1", 0, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener: %v", err)
	}
	port := sl1.Port()
	if port <= 0 {
		t.Fatalf("port 0 请求应得到系统分配端口，got %d", port)
	}

	sl2, release2, err := m.GetOrStartListener(ctx, "127.0.0.1", port, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener(reuse): %v", err)
	}
	if sl2 != sl1 {
		t.Fatalf("同端口的二次获取应复用同实例（%p != %p）", sl2, sl1)
	}

	// 两次 release 恰抵两次获取；第三次调用是幂等空操作，若误减
	// 计数变负，后续任何回收判定（ref==0）语义即被破坏。
	release1()
	release2()
	release1()
}

// TestBindListenerIdleReclaim 引用归零且空闲超时后：同端口再取得到
// 新实例（回收可见）；引用持有期间（ref>0）即使超时也不回收。
func TestBindListenerIdleReclaim(t *testing.T) {
	m := newTestBindManager(60 * time.Millisecond)
	ctx := context.Background()

	sl, release, err := m.GetOrStartListener(ctx, "127.0.0.1", 0, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener: %v", err)
	}
	port := sl.Port()

	// 引用持有期间超时不回收：等过两个闲置周期，同端口仍取回同实例。
	time.Sleep(150 * time.Millisecond)
	slHeld, releaseHeld, err := m.GetOrStartListener(ctx, "127.0.0.1", port, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener(held): %v", err)
	}
	if slHeld != sl {
		t.Fatalf("引用未释放时不应被回收（%p != %p）", slHeld, sl)
	}
	releaseHeld()

	// 全部引用归零 + 空闲超时 → 回收重建。
	release()
	awaitRebindReclaim(t, m, "127.0.0.1", port, sl)
}

// TestBindListenerTouchKeepsAlive 引用归零后持续 Touch 阻止回收：
// 监控协程巡检与 Touch 并发跑（-race 下验证原子化后竞争消亡），
// 停止 Touch 并等待超时后才放行回收。
func TestBindListenerTouchKeepsAlive(t *testing.T) {
	m := newTestBindManager(80 * time.Millisecond)
	ctx := context.Background()

	sl, release, err := m.GetOrStartListener(ctx, "127.0.0.1", 0, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener: %v", err)
	}
	port := sl.Port()
	release() // 引用归零，仅靠 Touch 续命

	stop := make(chan struct{})
	touchDone := make(chan struct{})
	go func() {
		defer close(touchDone)
		for {
			select {
			case <-stop:
				return
			default:
				sl.Touch()
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()

	// 跨越多个闲置周期：活跃续命下同端口仍取回同实例。
	time.Sleep(300 * time.Millisecond)
	slAlive, releaseAlive, err := m.GetOrStartListener(ctx, "127.0.0.1", port, testBindLogger())
	if err != nil {
		t.Fatalf("GetOrStartListener(alive): %v", err)
	}
	if slAlive != sl {
		t.Fatalf("持续 Touch 下不应被回收（%p != %p）", slAlive, sl)
	}
	releaseAlive()

	close(stop)
	<-touchDone

	// 停止 Touch 后放行回收。
	awaitRebindReclaim(t, m, "127.0.0.1", port, sl)
}
