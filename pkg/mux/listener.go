package mux

// Listener 把 Session 的接受流侧适配为 net.Listener：Accept 返回对端
// 打开的新流（已包装为 Stream）。上游是 Session；下游是按 net.Listener
// 消费流的既有服务代码（如 SOCKS5 服务端）；不变量：Close 等价于关闭
// 整个会话——listener 与会话同生共死，不单独持有资源。

import (
	"net"

	"github.com/threatexpert/gonc/v4/pkg/netx"
)

// Listener 是 Session 的 net.Listener 适配器。
type Listener struct {
	session *Session
}

// NewListener 构造会话的 listener 适配。
func NewListener(session *Session) *Listener {
	return &Listener{session: session}
}

// Accept 取对端打开的一条新流（无流时阻塞）。
func (l *Listener) Accept() (net.Conn, error) {
	return l.session.Accept()
}

// Close 关闭整个 mux 会话（listener 与会话同生共死）。
func (l *Listener) Close() error {
	return l.session.Close()
}

// Addr 返回监听占位地址（mux 流无网络语义）。
func (l *Listener) Addr() net.Addr {
	return netx.DummyAddr("mux")
}
