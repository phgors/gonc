// Package netx 的 conn 包装家族：管道替身（PipeConn）与占位地址
// （DummyAddr）——原先散落在 misc 的包装概念在此单一来源。
package netx

import (
	"net"
	"time"
)

// DummyAddr 是无网络语义连接（管道、mux 流、库内回环）的占位地址。
type DummyAddr string

func (d DummyAddr) Network() string { return string(d) }
func (d DummyAddr) String() string  { return string(d) }

// PipeConn 在协商连接与内置应用之间建立替身输入输出：应用侧以
// PipeConn 自身按 net.Conn 读写（app 末端），宿主侧经 Host 同一末端
// 读应用输出、写应用输入。
type PipeConn struct {
	net.Conn
	Host net.Conn
	app  net.Conn
}

// NewPipeConn 建立替身管道：原始连接承载地址信息，net.Pipe 两端
// 分属应用与宿主。
func NewPipeConn(originalConn net.Conn) *PipeConn {
	a, b := net.Pipe()

	return &PipeConn{
		Conn: originalConn,
		app:  a,
		Host: b,
	}
}

// 实现 net.Conn 接口（应用侧读写落在 app 末端）
func (p *PipeConn) Read(b []byte) (n int, err error) {
	return p.app.Read(b)
}

func (p *PipeConn) Write(b []byte) (n int, err error) {
	return p.app.Write(b)
}

func (p *PipeConn) Close() error {
	p.Host.Close()
	p.app.Close()
	return nil
}

func (p *PipeConn) CloseWrite() error {
	p.app.Close()
	return nil
}

// 保持其他方法（使用原始连接）
func (p *PipeConn) LocalAddr() net.Addr {
	return p.Conn.LocalAddr()
}
func (p *PipeConn) RemoteAddr() net.Addr {
	return p.Conn.RemoteAddr()
}

// deadline 仅作用于应用侧末端（与旧实现一致：宿主侧不设 deadline）
func (p *PipeConn) SetDeadline(t time.Time) error {
	return p.app.SetDeadline(t)
}
func (p *PipeConn) SetReadDeadline(t time.Time) error {
	return p.app.SetReadDeadline(t)
}
func (p *PipeConn) SetWriteDeadline(t time.Time) error {
	return p.app.SetWriteDeadline(t)
}
