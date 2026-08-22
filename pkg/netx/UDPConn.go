package netx

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// BoundUDPConn 是绑定单一远端的 UDP 连接替身：包过滤只收绑定对端的
// 数据，可选空闲超时与 socket 重建（打洞场景防火墙误伤后的自救）。
type BoundUDPConn struct {
	conn           net.PacketConn
	connmu         sync.Mutex
	supportRebuild bool     // Read 与写协程的 Rebuild 竞争时以锁互斥
	remoteAddr     net.Addr // nil 表示允许任意源地址
	keepOpen       bool     // Close 时不关闭底层连接（共享 socket 场景）
	closeChan      chan struct{}
	closeOnce      sync.Once // 保护closeChan
	connCloseOnce  sync.Once // 保护底层连接
	firstPacket    []byte    // 缓存的首包
	lastPacketAddr string

	lastActiveTime time.Time     // 最后一次收到合法数据的时间
	idleTimeout    time.Duration // 超时时间，0表示不启用
}

// NewBoundUDPConn 创建连接，remoteAddr为nil时允许任意源地址
func NewBoundUDPConn(conn net.PacketConn, raddr string, keepOpen bool) *BoundUDPConn {
	var remoteAddr net.Addr
	if raddr != "" {
		host, _, err := net.SplitHostPort(raddr)
		if err == nil {
			ip := net.ParseIP(host)
			if ip != nil {
				remoteAddr, _ = net.ResolveUDPAddr("udp", raddr)
			} else {
				remoteAddr = &NameUDPAddr{
					Net:     "name",
					Address: raddr,
				}
			}
		}
	}
	return &BoundUDPConn{
		conn:           conn,
		remoteAddr:     remoteAddr,
		keepOpen:       keepOpen,
		closeChan:      make(chan struct{}),
		lastActiveTime: time.Now(),
	}
}

// SetIdleTimeout 设置最大空闲时间，如果超过这个时间没收到数据，则Read返回错误
func (b *BoundUDPConn) SetIdleTimeout(timeout time.Duration) {
	b.idleTimeout = timeout
}

// SetRemoteAddr 动态设置目标地址
func (b *BoundUDPConn) SetRemoteAddr(addr string) error {
	udpaddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	b.remoteAddr = udpaddr
	return nil
}

// GetLastPacketRemoteAddr 返回最近一个收包的来源地址（打洞命中对端后
// 以此动态绑定）。
func (b *BoundUDPConn) GetLastPacketRemoteAddr() string {
	return b.lastPacketAddr
}

// SetSupportRebuild 启用后 Read 与写协程对底层 socket 的访问以锁互斥
// （写协程可能随时 Rebuild 替换 socket）。
func (b *BoundUDPConn) SetSupportRebuild(support bool) {
	b.supportRebuild = support
}

// Rebuild 关闭并按原地址重建底层 socket（同端口新 socket 绕开防火墙
// 对旧 socket 的发包限制），返回新连接。
func (b *BoundUDPConn) Rebuild() (*net.UDPConn, error) {
	b.connmu.Lock()
	defer b.connmu.Unlock()

	if b.conn == nil {
		return nil, fmt.Errorf("connection is nil, cannot rebuild")
	}

	localAddr := b.conn.LocalAddr().(*net.UDPAddr)
	nw := localAddr.Network()

	b.conn.Close()

	c, e := net.ListenUDP(nw, localAddr)
	if e != nil {
		return nil, e
	}

	b.conn = c
	return c, nil
}

// Read 读取下一个来自绑定对端的包：先吐缓存首包，再以 250ms 轮询读
// （配合重建锁与空闲超时），来源不符的包静默丢弃。
func (b *BoundUDPConn) Read(p []byte) (int, error) {
	select {
	case <-b.closeChan:
		return 0, io.EOF
	default:
	}

	// 处理首包
	if b.firstPacket != nil {
		n := copy(p, b.firstPacket)
		b.firstPacket = nil
		b.lastActiveTime = time.Now()
		return n, nil
	}

	for {
		if b.supportRebuild {
			b.connmu.Lock()
			if b.conn == nil {
				b.connmu.Unlock()
				return 0, fmt.Errorf("invalid conn object")
			}
		}
		b.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, addr, err := b.conn.ReadFrom(p)
		if b.supportRebuild {
			b.connmu.Unlock()
		}
		switch {
		case err == nil:
			addrValid := false
			udpAddr, ok := addr.(*net.UDPAddr)
			if !ok {
				nameAddr, ok := addr.(*NameUDPAddr)
				if !ok {
					return 0, fmt.Errorf("received address is not a *net.UDPAddr or *NameUDPAddr, it's a %T", addr)
				} else {
					//域名的地址，这里就只判断端口，因为可能域名被解析为IP了
					addrValid = b.remoteAddr == nil || isSamePort(nameAddr.String(), b.remoteAddr.String())
				}
			} else {
				addrValid = b.remoteAddr == nil || isSameUDPAddress(udpAddr, b.remoteAddr)
			}
			if addrValid {
				b.lastPacketAddr = addr.String()
				b.lastActiveTime = time.Now() // 更新最后活动时间
				return n, nil
			}
			continue

		case isTimeout(err):
			if b.idleTimeout > 0 {
				if time.Since(b.lastActiveTime) > b.idleTimeout {
					return 0, fmt.Errorf("idle timeout: no data received for %s", b.idleTimeout)
				}
			}
			select {
			case <-b.closeChan:
				return 0, io.EOF
			default:
				continue
			}

		default:
			return 0, err
		}
	}
}

// Write 发送数据（线程安全版）
func (b *BoundUDPConn) Write(p []byte) (int, error) {
	if b.remoteAddr == nil {
		return 0, fmt.Errorf("remote address not set")
	}
	return b.conn.WriteTo(p, b.remoteAddr)
}

// ReadFrom 语义同 Read，返回的地址恒为绑定对端。
func (b *BoundUDPConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = b.Read(p)
	if err == nil {
		return n, b.remoteAddr, err
	}
	return 0, nil, err
}

// WriteTo 仅允许向绑定对端发包（其他目标报错）。
func (b *BoundUDPConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if b.remoteAddr == nil {
		return 0, fmt.Errorf("remote address not set")
	}

	if !isSameUDPAddress(addr, b.remoteAddr) {
		return 0, fmt.Errorf("cannot write to %s, only bound to %s", addr.String(), b.remoteAddr.String())
	}

	return b.conn.WriteTo(p, b.remoteAddr)
}

// CloseWrite 半关闭（保持不变）
func (b *BoundUDPConn) CloseWrite() error {
	b.closeOnce.Do(func() {
		close(b.closeChan)
	})
	return nil
}

// Close 全关闭（保持不变）
func (b *BoundUDPConn) Close() error {
	b.CloseWrite()
	b.connCloseOnce.Do(func() {
		if !b.keepOpen {
			b.conn.Close()
		}
	})
	return nil
}

// LocalAddr 返回本地地址
func (b *BoundUDPConn) LocalAddr() net.Addr {
	b.connmu.Lock()
	defer b.connmu.Unlock()

	if b.conn == nil {
		return nil
	}
	return b.conn.LocalAddr()
}

// RemoteAddr 返回绑定的远端地址
func (b *BoundUDPConn) RemoteAddr() net.Addr {
	return b.remoteAddr
}

// SetDeadline 设置读写超时
func (b *BoundUDPConn) SetDeadline(t time.Time) error {
	return b.conn.SetDeadline(t)
}

// SetReadDeadline 设置读超时
func (b *BoundUDPConn) SetReadDeadline(t time.Time) error {
	return b.conn.SetReadDeadline(t)
}

// SetWriteDeadline 设置写超时
func (b *BoundUDPConn) SetWriteDeadline(t time.Time) error {
	return b.conn.SetWriteDeadline(t)
}

// PacketConnWrapper 把流式 net.Conn 伪装成 PacketConn（远端地址固定，
// 供 DTLS 等需要包语义的层使用）。
type PacketConnWrapper struct {
	conn  net.Conn
	raddr net.Addr
}

// NewPacketConnWrapper 构造流连接的包语义包装。
func NewPacketConnWrapper(c net.Conn, r net.Addr) *PacketConnWrapper {
	return &PacketConnWrapper{
		conn:  c,
		raddr: r,
	}
}

func (d *PacketConnWrapper) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := d.conn.Read(b)
	return n, d.raddr, err
}

func (d *PacketConnWrapper) WriteTo(b []byte, addr net.Addr) (int, error) {
	return d.conn.Write(b)
}

func (d *PacketConnWrapper) Close() error {
	return d.conn.Close()
}

func (d *PacketConnWrapper) LocalAddr() net.Addr {
	return d.conn.LocalAddr()
}

func (d *PacketConnWrapper) SetDeadline(t time.Time) error {
	return d.conn.SetDeadline(t)
}

func (d *PacketConnWrapper) SetReadDeadline(t time.Time) error {
	return d.conn.SetReadDeadline(t)
}

func (d *PacketConnWrapper) SetWriteDeadline(t time.Time) error {
	return d.conn.SetWriteDeadline(t)
}

// ConnFromPacketConn 将一个 net.PacketConn 适配为 net.Conn 接口。
// 它会将所有 Write 操作都发送到固定的远端地址。
type ConnFromPacketConn struct {
	net.PacketConn
	SupportNameUDPAddr bool
	updateNameUDPAddr  bool
	remoteAddr         net.Addr
}

// NewConnFromPacketConn 创建一个 net.Conn，其通信被绑定到一个固定的远端地址。
func NewConnFromPacketConn(pc net.PacketConn, supportNameUDPAddr bool, raddr string) (*ConnFromPacketConn, error) {
	conn := &ConnFromPacketConn{
		PacketConn: pc,
	}
	err := conn.Config(supportNameUDPAddr, raddr)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Config 重设远端地址（中继共享连接复用适配层时调用）。
func (c *ConnFromPacketConn) Config(supportNameUDPAddr bool, raddr string) error {
	var remoteAddr net.Addr
	if raddr != "" {
		host, _, err := net.SplitHostPort(raddr)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip != nil {
			remoteAddr, err = net.ResolveUDPAddr("udp", raddr)
			if err != nil {
				return err
			}
		} else if supportNameUDPAddr {
			remoteAddr = &NameUDPAddr{
				Net:     "name",
				Address: raddr,
			}
		} else {
			return fmt.Errorf("invalid remote address: %s", raddr)
		}
	}
	c.updateNameUDPAddr = false
	c.SupportNameUDPAddr = supportNameUDPAddr
	c.remoteAddr = remoteAddr
	return nil
}

// Read 从连接中读取数据。它会忽略数据包的来源地址。
func (c *ConnFromPacketConn) Read(b []byte) (int, error) {
	// 调用底层的 ReadFrom，但忽略返回的 addr
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		if c.SupportNameUDPAddr && !c.updateNameUDPAddr {
			//第一个回复包，把NameUDPAddr的地址更新一下
			c.remoteAddr = a
			c.updateNameUDPAddr = true
		}
	}
	return n, err
}

// Write 将数据写入到固定的远端地址。
func (c *ConnFromPacketConn) Write(b []byte) (int, error) {
	if c.remoteAddr == nil {
		return 0, fmt.Errorf("remote address not set")
	}
	return c.PacketConn.WriteTo(b, c.remoteAddr)
}

// RemoteAddr 返回固定的远端地址。
func (c *ConnFromPacketConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

// isSameUDPAddress 判断两个地址是否同一 UDP 端点（IP+端口；非 UDPAddr
// 时退化为字符串比较）。
func isSameUDPAddress(addr1, addr2 net.Addr) bool {
	daddr1, ok1 := addr1.(*net.UDPAddr)
	daddr2, ok2 := addr2.(*net.UDPAddr)
	if ok1 && ok2 {
		if !(daddr2.IP.Equal(daddr1.IP) && daddr2.Port == daddr1.Port) {
			return false
		}
	} else if addr1.String() != addr2.String() {
		return false
	}
	return true
}

// isSamePort 判断两个地址串的端口是否一致（域名远端解析后 IP 会变，
// 仅比较端口）。
func isSamePort(a, b string) bool {
	_, portA, errA := net.SplitHostPort(a)
	_, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil {
		return false // 无法解析就视为不一致
	}
	return portA == portB
}

// IsConnRefused 判断错误链中是否为 ECONNREFUSED（UDP 场景意为先前
// 发出的包被对端 ICMP 拒绝）。
func IsConnRefused(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			return sysErr.Err == syscall.ECONNREFUSED
		}
		// 有些系统直接是 syscall.Errno
		if errno, ok := opErr.Err.(syscall.Errno); ok {
			return errno == syscall.ECONNREFUSED
		}
	}
	return false
}

// 判断是否是超时错误
func isTimeout(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

// timeoutError 是实现 net.Error 的自定义超时错误。
type timeoutError struct {
	op      string
	timeout bool
}

func (e *timeoutError) Error() string {
	return e.op + ": i/o timeout"
}

func (e *timeoutError) Timeout() bool {
	return e.timeout
}

func (e *timeoutError) Temporary() bool {
	return true
}

// newTimeoutError 构造超时错误。
func newTimeoutError(op string, isTimeout bool) error {
	return &timeoutError{op: op, timeout: isTimeout}
}

// NameUDPAddr 是以域名表达的 UDP 远端（域名无法解析为 IP 时保留原名，
// 首个回复包到达后由包装层替换为实际地址）。
type NameUDPAddr struct {
	Net     string // 固定为 "name"
	Address string
}

func (a *NameUDPAddr) Network() string {
	return a.Net
}

func (a *NameUDPAddr) String() string {
	return a.Address
}
