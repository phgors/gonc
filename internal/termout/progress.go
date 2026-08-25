package termout

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ProgressStats 会话级聚合流量统计：Update 走原子累加（数据面热路径、
// 多连接并发写）；ResetStart/Stats/StartTime 读写非原子时间与基线字段，
// 以 mu 互斥——并行接纳下 ResetStart（首连接就绪）会与渲染协程的 Stats
// 并发，若无锁即数据竞争。
type ProgressStats struct {
	totalBytes int64
	lastBytes  int64
	startTime  time.Time
	lastTime   time.Time
	lastSpeed  float64

	mu sync.Mutex
}

type StatResult struct {
	TotalBytes int64
	SpeedBps   float64
}

func NewProgressStats() *ProgressStats {
	now := time.Now()
	return &ProgressStats{
		startTime: now,
		lastTime:  now,
	}
}

func (p *ProgressStats) ResetStart() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.startTime = now
	p.lastTime = now
}

func (p *ProgressStats) Update(n int64) {
	// 2. 使用原子操作累加，这是线程安全的
	atomic.AddInt64(&p.totalBytes, n)
}

func (p *ProgressStats) Stats(now time.Time, final bool) StatResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	// 3. 安全读取当前的总字节数
	// 即使 Update 正在并发写入，这里也能读到完整的最新值
	currentTotal := atomic.LoadInt64(&p.totalBytes)

	var timeDiff float64
	var bytesDiff int64

	if final {
		timeDiff = now.Sub(p.startTime).Seconds()
		bytesDiff = currentTotal // 使用读取到的原子值
	} else {
		timeDiff = now.Sub(p.lastTime).Seconds()
		bytesDiff = currentTotal - p.lastBytes // 使用读取到的原子值
	}

	var speed float64
	if timeDiff > 0 {
		speed = float64(bytesDiff) / timeDiff
		p.lastSpeed = speed
	} else {
		speed = p.lastSpeed
	}

	p.lastTime = now
	p.lastBytes = currentTotal // 更新 lastBytes

	return StatResult{
		TotalBytes: currentTotal,
		SpeedBps:   speed,
	}
}

func (p *ProgressStats) StartTime() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.startTime
}

func FormatBytes(bytes int64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB"}
	value := float64(bytes)

	for _, unit := range units {
		if value < 1024.0 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
		value /= 1024.0
	}
	return fmt.Sprintf("%.1f YiB", value)
}
