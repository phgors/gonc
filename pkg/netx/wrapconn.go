// Package netx 的 conn 包装家族：管道替身（PipeConn）与占位地址
// （DummyAddr）——原先散落在 misc 的包装概念在此单一来源。
package netx

import (
	"io"
	"net"
	"time"
)

// DummyAddr 是无网络语义连接（管道、mux 流、库内回环）的占位地址。
type DummyAddr string

func (d DummyAddr) Network() string { return string(d) }
func (d DummyAddr) String() string  { return string(d) }

// PipeConn 在协商连接与内置应用之间建立替身输入输出：
// 应用侧以 PipeConn 自身按 net.Conn 读写，宿主侧经 In 读应用输出、
// 经 Out 写应用输入（同一对内存管道的两端）。
type PipeConn struct {
	net.Conn
	In, in   net.Conn
	Out, out net.Conn
}

func NewPipeConn(originalConn net.Conn) *PipeConn {
	a, b := net.Pipe()

	return &PipeConn{
		Conn: originalConn,
		in:   a,
		Out:  b,
		In:   b,
		out:  a,
	}
}

// 实现 net.Conn 接口
func (p *PipeConn) Read(b []byte) (n int, err error) {
	return p.in.Read(b)
}

func (p *PipeConn) Write(b []byte) (n int, err error) {
	return p.out.Write(b)
}

func (p *PipeConn) Close() error {
	p.Out.Close()
	p.out.Close()
	return nil
}

func (p *PipeConn) CloseWrite() error {
	if c, ok := p.out.(io.Closer); ok {
		c.Close()
	}
	return nil
}

// 保持其他方法（使用原始连接）
func (p *PipeConn) LocalAddr() net.Addr {
	return p.Conn.LocalAddr()
}
func (p *PipeConn) RemoteAddr() net.Addr {
	return p.Conn.RemoteAddr()
}
func (p *PipeConn) SetDeadline(t time.Time) error {
	err := p.in.SetDeadline(t)
	if err != nil {
		return err
	}
	err = p.out.SetDeadline(t)
	return err
}
func (p *PipeConn) SetReadDeadline(t time.Time) error {
	return p.in.SetReadDeadline(t)
}
func (p *PipeConn) SetWriteDeadline(t time.Time) error {
	return p.out.SetWriteDeadline(t)
}
