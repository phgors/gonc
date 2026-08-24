package netx

import (
	"io"
	"log"
	"net"
	"sync"
	"testing"
	"time"
)

// scriptedPacketConn 是阻塞式脚本 PacketConn：ReadFrom 等在注入通道上
//（无超时轮询）、Close 后返回 ErrClosed——驱动 UDPSessionDialer 的
// readLoop 全程无 socket（fakePacketConn 的即时超时形态会令 readLoop
// 空转，故另立此类型）。local 给定具体 IP（非通配），dialUDP 因此跳过
// 真网络探测本地出口的兜底路径。
type scriptedPacketConn struct {
	reads     chan scriptedPacket
	wmu       sync.Mutex
	writes    []fakeWrite
	closed    chan struct{}
	closeOnce sync.Once
	local     *net.UDPAddr
}

type scriptedPacket struct {
	addr net.Addr
	data []byte
}

func newScriptedPacketConn(port int) *scriptedPacketConn {
	return &scriptedPacketConn{
		reads:  make(chan scriptedPacket, 16),
		closed: make(chan struct{}),
		local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
	}
}

func (c *scriptedPacketConn) feed(addr net.Addr, data string) {
	c.reads <- scriptedPacket{addr: addr, data: []byte(data)}
}

func (c *scriptedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.reads:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *scriptedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.wmu.Lock()
	c.writes = append(c.writes, fakeWrite{addr: addr, data: append([]byte(nil), p...)})
	c.wmu.Unlock()
	return len(p), nil
}

func (c *scriptedPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedPacketConn) LocalAddr() net.Addr                              { return c.local }
func (c *scriptedPacketConn) SetDeadline(time.Time) error                      { return nil }
func (c *scriptedPacketConn) SetReadDeadline(time.Time) error                  { return nil }
func (c *scriptedPacketConn) SetWriteDeadline(time.Time) error                 { return nil }

var (
	udpPeerX = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 30), Port: 3330}
	udpPeerY = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 40), Port: 4440}
	udpPeerZ = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 50), Port: 5550}
)

func newFakeDialer(t *testing.T) (*UDPSessionDialer, *scriptedPacketConn) {
	t.Helper()
	pc := newScriptedPacketConn(51000)
	d, err := NewUDPSessionDialer(pc, true, 1500, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("NewUDPSessionDialer: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d, pc
}

func readConn(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return string(buf[:n])
}

// TestUDPSessionFanOut1toN 同一远端的多条虚拟连接共享入包（引用计数
// 广播）：一包到达，两条连接各得一份完整拷贝。
func TestUDPSessionFanOut1toN(t *testing.T) {
	d, pc := newFakeDialer(t)
	c1, err := d.dialUDP("udp", udpPeerX)
	if err != nil {
		t.Fatalf("dialUDP c1: %v", err)
	}
	defer c1.Close()
	c2, err := d.dialUDP("udp", udpPeerX)
	if err != nil {
		t.Fatalf("dialUDP c2: %v", err)
	}
	defer c2.Close()

	pc.feed(udpPeerX, "broadcast-payload")
	if got := readConn(t, c1); got != "broadcast-payload" {
		t.Fatalf("c1 got %q", got)
	}
	if got := readConn(t, c2); got != "broadcast-payload" {
		t.Fatalf("c2 got %q", got)
	}
}

// TestUDPSessionDemuxBySource readLoop 按源地址分发：来自 X 的包只进
// X 的连接，Y 的连接读不到。
func TestUDPSessionDemuxBySource(t *testing.T) {
	d, pc := newFakeDialer(t)
	connX, _ := d.dialUDP("udp", udpPeerX)
	defer connX.Close()
	connY, _ := d.dialUDP("udp", udpPeerY)
	defer connY.Close()

	pc.feed(udpPeerX, "for-x")
	if got := readConn(t, connX); got != "for-x" {
		t.Fatalf("connX got %q", got)
	}
	connY.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := connY.Read(make([]byte, 64)); err == nil {
		t.Fatal("connY 不应收到 X 的包")
	}
}

// TestUDPSessionAcceptNewSource 无匹配会话的新来源包走被动接入：连接
// 经 acceptCh 交付，首包即在其读缓冲里。
func TestUDPSessionAcceptNewSource(t *testing.T) {
	d, pc := newFakeDialer(t)

	pc.feed(udpPeerZ, "knock-knock")
	select {
	case conn := <-d.acceptCh:
		defer conn.Close()
		if got := readConn(t, conn); got != "knock-knock" {
			t.Fatalf("首包 got %q", got)
		}
		if conn.RemoteAddr().String() != udpPeerZ.String() {
			t.Fatalf("接入远端 = %s, want %s", conn.RemoteAddr(), udpPeerZ)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("新来源包未进入 Accept 队列")
	}
}

// TestUDPSessionRecentlyClosedSuppression 近期关闭抑制：对端连接关闭后
// 10 秒内的再次来包不触发新接入（防快速重连串扰）。
func TestUDPSessionRecentlyClosedSuppression(t *testing.T) {
	d, pc := newFakeDialer(t)
	conn, err := d.dialUDP("udp", udpPeerZ)
	if err != nil {
		t.Fatalf("dialUDP: %v", err)
	}
	conn.Close()

	pc.feed(udpPeerZ, "reconnect-attempt")
	select {
	case conn := <-d.acceptCh:
		conn.Close()
		t.Fatal("近期关闭地址的包不应触发新接入")
	case <-time.After(300 * time.Millisecond):
		// 抑制生效：未接入即通过
	}
}

// TestUDPSessionWritePassthrough 写直通共享 socket 的 WriteTo，目标为
// 各自绑定的远端。
func TestUDPSessionWritePassthrough(t *testing.T) {
	d, pc := newFakeDialer(t)
	connX, _ := d.dialUDP("udp", udpPeerX)
	defer connX.Close()
	connY, _ := d.dialUDP("udp", udpPeerY)
	defer connY.Close()

	if _, err := connX.Write([]byte("to-x")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := connY.Write([]byte("to-y")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	if len(pc.writes) != 2 ||
		pc.writes[0].addr.String() != udpPeerX.String() || string(pc.writes[0].data) != "to-x" ||
		pc.writes[1].addr.String() != udpPeerY.String() || string(pc.writes[1].data) != "to-y" {
		t.Fatalf("写捕获不符: %+v", pc.writes)
	}
}

// TestUDPSessionReadDeadline 读超时确定性验证：无包时按连接级 deadline
// 报超时错误。
func TestUDPSessionReadDeadline(t *testing.T) {
	d, _ := newFakeDialer(t)
	conn, _ := d.dialUDP("udp", udpPeerX)
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	_, err := conn.Read(make([]byte, 64))
	if err == nil || !isTimeout(err) {
		t.Fatalf("期望超时错误, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("超时粒度失真: %v", elapsed)
	}
}

// TestUDPSessionCloseSemantics Close 语义：打断 readLoop（Close 不挂起）、
// acceptCh 关闭、后续拨号报 ErrClosed。
func TestUDPSessionCloseSemantics(t *testing.T) {
	pc := newScriptedPacketConn(51001)
	d, err := NewUDPSessionDialer(pc, true, 1500, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("NewUDPSessionDialer: %v", err)
	}
	conn, _ := d.dialUDP("udp", udpPeerX)

	done := make(chan error, 1)
	go func() { done <- d.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close 未打断 readLoop（挂起）")
	}

	// acceptCh 已关闭（读得到 ok=false）
	if _, ok := <-d.acceptCh; ok {
		t.Fatal("Close 后 acceptCh 应已关闭")
	}
	// 虚拟连接已随之关闭
	if _, err := conn.Read(make([]byte, 8)); err == nil {
		t.Fatal("Close 后虚拟连接应不可读")
	}
	if _, err := d.dialUDP("udp", udpPeerY); err != net.ErrClosed {
		t.Fatalf("Close 后拨号应报 ErrClosed, got %v", err)
	}
}
