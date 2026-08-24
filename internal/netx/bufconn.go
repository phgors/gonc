package netx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
)

// BufferedConn 包装 net.Conn 和 bufio.Reader
// 使得我们可以先 Peek，然后再像普通 net.Conn 一样读取
type BufferedConn struct {
	net.Conn
	Reader *bufio.Reader
}

// Read 重写 Read 方法，优先从 bufio.Reader 中读取
func (c *BufferedConn) Read(p []byte) (n int, err error) {
	return c.Reader.Read(p)
}

// NewBufferedConn 创建一个新的带缓冲连接
func NewBufferedConn(c net.Conn) *BufferedConn {
	return &BufferedConn{
		Conn:   c,
		Reader: bufio.NewReader(c),
	}
}

// ReadString 逐字节读取直到分隔符（含）或 EOF，超过 maxLen 报错。
func ReadString(conn io.Reader, delim byte, maxLen int) (string, error) {
	var buf []byte
	tmp := make([]byte, 1)

	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[0])

			// --- 新增：检查长度限制 ---
			if len(buf) > maxLen {
				return "", fmt.Errorf("string too long: exceeded maxLen=%d", maxLen)
			}

			if tmp[0] == delim {
				return string(buf), nil
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
	}
}
