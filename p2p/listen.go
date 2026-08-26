package p2p

// 监听（listen）门面：等待侧以 net.Listener 的习惯语义常驻等待——内部
// 由常驻接纳器实现（长订阅、按 tid 认领、并发流水线，ADR-0013），每条
// 接纳流水线把协商完毕的连接经 Accept 交付宿主。生命周期归宿主：Listen
// 永续，Close 后 Accept 返回错误；单发接纳 = 宿主 Accept 一次后自行
// Close，库不做自动关闭的隐式魔法。状态经 Options 的四个事件回调抛出。

import (
	"context"
	"fmt"
)

// Listener P2P 会话的等待侧端点：Accept 阻塞返回协商完毕、携带对端
// 标识（tid）的连接。内部是常驻接纳器——长信令订阅 + 每对端独立接纳
// 流水线，常驻性与并发接纳度正交（Options.MaxInFlight）。
type Listener struct {
	opts   Options
	ctx    context.Context
	cancel context.CancelFunc

	acceptor *waitAcceptor
	conns    chan *Conn
}

// Listen 启动等待侧端点：建会合信令会话后常驻等待接入。opts 的
// SessionKey 与 Salt 必填（缺失即哨兵错误），其余默认值见 Options；
// 非法输入（套件名拼错等）在启动前即报错。就绪时触发
// Options.OnListenReady（nil 不触发）。
func Listen(ctx context.Context, opts Options) (*Listener, error) {
	opts, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	lctx, cancel := context.WithCancel(ctx)
	l := &Listener{
		opts:   opts,
		ctx:    lctx,
		cancel: cancel,
		conns:  make(chan *Conn),
	}

	l.acceptor, err = startWaitAcceptor(lctx, waitAcceptorConfig{
		SessionUID:      opts.SessionKey,
		Salt:            opts.Salt,
		WaitTopicPrefix: opts.WaitTopicPrefix,
		LocalIP:         opts.LocalIP,
		LogWriter:       opts.Logger.Writer(),
		MaxInFlight:     opts.MaxInFlight,
		NewSignal:       opts.NewSignal,
		PeerDial:        l.admitPeer,
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("p2p listen: %w", err)
	}
	if opts.OnListenReady != nil {
		opts.OnListenReady()
	}
	return l, nil
}

// Accept 阻塞等待下一个对端接入，返回协商完毕、可直接读写的连接。
// Listener 关闭或 Listen 的 ctx 取消后返回错误（包装取消原因）。
func (l *Listener) Accept() (*Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.ctx.Done():
		return nil, fmt.Errorf("p2p listener closed: %w", context.Cause(l.ctx))
	}
}

// Close 停止等待并回收接纳器（在飞流水线随 ctx 取消终止；尚未 Accept
// 的已建连接被丢弃关闭）。幂等语义由底层 ctx 取消保证。
func (l *Listener) Close() {
	l.cancel()
	l.acceptor.Close()
}

// admitPeer 单个对端的接纳流水线尾段：建连（打洞 + 协商）→ 包成 Conn
// （tid 元数据随连接下沉）→ 交付 Accept。
//
// 上游: waitAcceptor 的 PeerDial（接纳器流水线）
// 下游: establish · conns 通道（交付 Accept）
// 不变量: signal 为接纳器共享会话、本函数不关闭；宿主不 Accept 时在
//
//	交付处阻塞形成接纳背压，ctx 取消即放弃交付并关闭连接；已交付的
//	连接不随 Listener 关闭（单发接纳的 Close 归宿主）
func (l *Listener) admitPeer(ctx context.Context, tid string, signal SignalingSession) {
	opts := l.opts
	clean := cleanTid(tid)
	if opts.OnAdmit != nil {
		opts.OnAdmit(clean)
	}
	nconn, info, err := establish(ctx, opts, tid, true, signal)
	if err != nil {
		if opts.OnAdmitDone != nil {
			opts.OnAdmitDone(clean, err)
		}
		return
	}
	conn := &Conn{Conn: nconn, tid: clean, nconn: nconn, info: info}
	if opts.OnPeerConnected != nil {
		opts.OnPeerConnected(conn)
	}
	if opts.OnAdmitDone != nil {
		opts.OnAdmitDone(clean, nil)
	}
	select {
	case l.conns <- conn:
	case <-ctx.Done():
		conn.Close()
	}
}
