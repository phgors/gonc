package netx

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// ControlUDP 是 Windows 的 UDP socket 控制器：设置 SO_REUSEADDR
// （Windows 无 SO_REUSEPORT）。
func ControlUDP(network, address string, c syscall.RawConn) (err error) {
	_ = c.Control(func(fd uintptr) {
		if err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1); err != nil {
			return
		}
	})

	return
}

// ControlTCP 同 ControlUDP（Windows 下两者等价）。
var ControlTCP = ControlUDP

// SetUDPTTL 设置 UDP socket 的 IP TTL（打洞短 TTL 探测）。
func SetUDPTTL(pconn net.PacketConn, ttl int) error {
	conn, ok := pconn.(*net.UDPConn)
	if !ok {
		return fmt.Errorf("expected *net.UDPConn, got %T", pconn)
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("get rawconn error: %v", err)
	}

	var sockErr error
	err = rawConn.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	})
	if sockErr != nil {
		return sockErr
	}
	if err != nil {
		return err
	}
	return nil
}

// isMessageSizeError 检查是否为 Windows 的 "message too long"（WSAEMSGSIZE）。
func isMessageSizeError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var sysErr *os.SyscallError
		if errors.As(opErr.Err, &sysErr) {
			return sysErr.Err == windows.WSAEMSGSIZE
		}
	}
	return false
}
