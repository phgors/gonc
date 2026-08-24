package netx

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePacketConn 是内存 PacketConn：脚本化注入读序列、捕获写与关闭，
// 读尽即返回超时错误（模拟真实 socket 的 deadline 到期，令 BoundUDPConn
// 的 250ms 轮询即时走空转路径——全程无 socket、无真实等待）。
type fakePacketConn struct {
	mu      sync.Mutex
	reads   []fakeRead
	writes  []fakeWrite
	deadln  time.Time
	closed  bool
	local   net.Addr
	dropped int // 被丢弃的非法读脚本计数（观察用）
}

type fakeRead struct {
	addr net.Addr
	data []byte
	err  error
}

type fakeWrite struct {
	addr net.Addr
	data []byte
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reads) == 0 {
		return 0, nil, newTimeoutError("read", true)
	}
	r := f.reads[0]
	f.reads = f.reads[1:]
	if r.err != nil {
		return 0, nil, r.err
	}
	n := copy(p, r.data)
	return n, r.addr, nil
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	f.writes = append(f.writes, fakeWrite{addr: addr, data: append([]byte(nil), p...)})
	return len(p), nil
}

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakePacketConn) LocalAddr() net.Addr { return f.local }

func (f *fakePacketConn) SetDeadline(t time.Time) error      { return f.SetReadDeadline(t) }
func (f *fakePacketConn) SetReadDeadline(t time.Time) error  { f.mu.Lock(); f.deadln = t; f.mu.Unlock(); return nil }
func (f *fakePacketConn) SetWriteDeadline(t time.Time) error { return nil }

func (f *fakePacketConn) feed(addr net.Addr, data string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, fakeRead{addr: addr, data: []byte(data)})
}

var (
	peerA = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1111}
	peerB = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 2222}
)

// TestBoundUDPConnSourceFilter 绑定对端之外的包静默丢弃、对端包放行并
// 记录来源。
func TestBoundUDPConnSourceFilter(t *testing.T) {
	pc := &fakePacketConn{}
	pc.feed(peerB, "from-stranger")
	pc.feed(peerA, "from-peer")
	b := NewBoundUDPConn(pc, peerA, false)

	buf := make([]byte, 64)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "from-peer" {
		t.Fatalf("got %q, want 对端包（异源包应被丢弃）", buf[:n])
	}
	if got := b.GetLastPacketRemoteAddr(); got != peerA.String() {
		t.Fatalf("lastPacketAddr = %q, want %q", got, peerA.String())
	}
}

// TestBoundUDPConnIdleTimeout 空闲超时：收到包刷新活跃时钟，静默超过
// 时限后 Read 报 idle timeout。
func TestBoundUDPConnIdleTimeout(t *testing.T) {
	pc := &fakePacketConn{}
	pc.feed(peerA, "keepalive")
	b := NewBoundUDPConn(pc, peerA, false)
	b.SetIdleTimeout(60 * time.Millisecond)

	buf := make([]byte, 64)
	if _, err := b.Read(buf); err != nil {
		t.Fatalf("首包读取: %v", err)
	}

	// 脚本读尽 → fake 即时超时 → Read 进入空转轮询；未超 idleTimeout
	// 前不报错——越过空闲时限后必须报 idle timeout 而非永转。
	done := make(chan error, 1)
	go func() {
		_, err := b.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "idle timeout") {
			t.Fatalf("期望 idle timeout 错误, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("空闲超时未触发（Read 永转）")
	}
}

// TestBoundUDPConnCloseKeepOpen keepOpen 护栏：Close 不关底层连接；
// 关闭后 Read 返回 EOF。
func TestBoundUDPConnCloseKeepOpen(t *testing.T) {
	pc := &fakePacketConn{}
	b := NewBoundUDPConn(pc, peerA, true)

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if pc.closed {
		t.Fatal("keepOpen=true 不应关闭底层连接")
	}

	buf := make([]byte, 8)
	if _, err := b.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("Close 后 Read 应返回 EOF, got %v", err)
	}

	pc2 := &fakePacketConn{}
	b2 := NewBoundUDPConn(pc2, peerA, false)
	b2.Close()
	if !pc2.closed {
		t.Fatal("keepOpen=false 应关闭底层连接")
	}
}

// TestBoundUDPConnWriteToBoundOnly 仅允许向绑定对端发包。
func TestBoundUDPConnWriteToBoundOnly(t *testing.T) {
	pc := &fakePacketConn{}
	b := NewBoundUDPConn(pc, peerA, false)

	if _, err := b.WriteTo([]byte("x"), peerB); err == nil {
		t.Fatal("向非绑定对端发包应报错")
	}
	n, err := b.WriteTo([]byte("hello"), peerA)
	if err != nil || n != 5 {
		t.Fatalf("WriteTo 绑定对端: n=%d err=%v", n, err)
	}
	if len(pc.writes) != 1 || pc.writes[0].addr.String() != peerA.String() || string(pc.writes[0].data) != "hello" {
		t.Fatalf("写捕获不符: %+v", pc.writes)
	}
}

// TestConnFromPacketConnFirstReplyRebind 域名远端的首个回复包改绑实际
// 地址（域名无法预解析时的自适应）。
func TestConnFromPacketConnFirstReplyRebind(t *testing.T) {
	pc := &fakePacketConn{}
	c, err := NewConnFromPacketConn(pc, true, "example.com:53")
	if err != nil {
		t.Fatalf("NewConnFromPacketConn: %v", err)
	}
	if _, ok := c.RemoteAddr().(*NameUDPAddr); !ok {
		t.Fatalf("初始远端应为 NameUDPAddr, got %T", c.RemoteAddr())
	}

	pc.feed(peerA, "reply")
	buf := make([]byte, 32)
	if _, err := c.Read(buf); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := c.RemoteAddr(); got.String() != peerA.String() {
		t.Fatalf("首包后应改绑实际地址 %s, got %s", peerA, got)
	}

	// 改绑后的写走向实际地址
	if _, err := c.Write([]byte("go")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if len(pc.writes) != 1 || pc.writes[0].addr.String() != peerA.String() {
		t.Fatalf("写应落向改绑地址: %+v", pc.writes)
	}
}

// TestConnFromPacketConnWriteFixed 非域名形态：写恒向配置的固定远端。
func TestConnFromPacketConnWriteFixed(t *testing.T) {
	pc := &fakePacketConn{}
	c, err := NewConnFromPacketConn(pc, false, "10.0.0.1:1111")
	if err != nil {
		t.Fatalf("NewConnFromPacketConn: %v", err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if pc.writes[0].addr.String() != peerA.String() {
		t.Fatalf("写落点 %s, want %s", pc.writes[0].addr, peerA)
	}

	// 非域名且地址非 IP → 报错（无法构造远端）
	if _, err := NewConnFromPacketConn(&fakePacketConn{}, false, "not-an-ip:1"); err == nil {
		t.Fatal("非 IP 且不支持域名时应报错")
	}
}

// TestNameUDPAddr 域名地址的 Network/String 形态。
func TestNameUDPAddr(t *testing.T) {
	a := &NameUDPAddr{Net: "name", Address: "example.com:53"}
	if a.Network() != "name" || a.String() != "example.com:53" {
		t.Fatalf("Network/String 形态不符: %s %s", a.Network(), a.String())
	}
}
