package netx

// 连接桥接与关闭判别的共享原语。
// 上游是 pkg/mux、pkg/socks5 与 internal/apps 的转发路径；下游是标准库
// io/net；不变量：双向桥接的 30 秒收尾窗口语义全仓单一来源，任何调整
// 须同步评估 mux 隧道与 SOCKS5 转发两条链路。

import (
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// IsExpectedNetClose 判断错误是否为连接的正常关闭（EOF/已关闭）。
func IsExpectedNetClose(err error) bool {
	if err == nil {
		return false
	}
	return err == io.EOF ||
		errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "use of closed network connection")
}

// copyDirectionError 是 streamCopy 回传的错误及其方向编号。
type copyDirectionError struct {
	id  int
	err error
}

// streamCopy 单向拷贝：结束后对支持半关闭的一端收尾，并回传方向编号与错误。
func streamCopy(dst io.WriteCloser, src io.Reader, errCh chan<- copyDirectionError, id int) {
	type closeWriter interface {
		CloseWrite() error
	}
	_, err := io.Copy(dst, src)
	if tcpConn, ok := dst.(closeWriter); ok {
		_ = tcpConn.CloseWrite()
	}
	errCh <- copyDirectionError{id: id, err: err}
}

// BidirectionalCopy 双向桥接：任一方向结束即给另一方向 30 秒收尾窗口
// （半关闭语义下常能无感排空），随后整体结束。
func BidirectionalCopy(local io.ReadWriteCloser, stream io.ReadWriteCloser) {
	errCh := make(chan copyDirectionError, 2)
	go streamCopy(stream, local, errCh, 1)
	go streamCopy(local, stream, errCh, 2)
	<-errCh // 等第一个方向结束
	// 给另一个方向最多30秒完成
	if conn, ok := stream.(net.Conn); ok {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	if conn, ok := local.(net.Conn); ok {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	<-errCh // 等第二个方向
}
