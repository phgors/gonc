package p2p

// 拨号（dial）门面：呼叫侧一步拿到协商完毕的连接——会合打招呼（SYN@/
// ACK@ 交换取 salt）→ 建连尾段（establish：套件决策 → 穿透 → 协商）。
// 宿主不需要知道会合、打洞与协商的存在。

import (
	"context"
	"fmt"
)

// Dial 发起一次 P2P 会话拨号：ctx 携带取消与超时；opts 的会话密钥与
// salt 必填（缺失即 ErrMissingSessionKey/ErrMissingSalt）、WaitTopicPrefix
// 须与等待侧一致才会合。套件意向经会合载荷控制段（cs=<suite>）送达
// 等待侧，两侧协商同一套件。返回的连接已协商完毕，tid 为本次会话的
// 对端标识；连接事件触发 Options.OnPeerConnected（nil 不触发）后返回。
func Dial(ctx context.Context, opts Options) (*Conn, error) {
	opts, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	logWriter := opts.Logger.Writer()

	// 注入的信令源供给本次拨号全程（会合入口与穿透主循环共用）；
	// nil 时由会合函数自建真 MQTT 会话并随返回值移交所有权。
	var signal SignalingSession
	ownsSignal := false
	if opts.NewSignal != nil {
		signal, err = opts.NewSignal(ctx, logWriter)
		if err != nil {
			return nil, fmt.Errorf("p2p dial: signal source: %w", err)
		}
		ownsSignal = true
	}

	helloPayload := HelloPayload{Control: []string{"cs=" + opts.CipherSuite}}
	tid, session, err := mqttHelloSession(ctx, opts.SessionKey, opts.Salt, opts.WaitTopicPrefix, opts.LocalIP, helloPayload, dialRendezvousTimeout, logWriter, signal)
	if err != nil {
		if ownsSignal {
			signal.Close()
		}
		return nil, fmt.Errorf("p2p dial: rendezvous: %w", err)
	}
	// 会合返回的会话（注入同体或自建新会话）随拨号结束关闭——
	// 自建形态的所有权由会合函数移交到本函数，不得泄漏。
	defer session.Close()

	nconn, info, err := establish(ctx, opts, tid, true, session)
	if err != nil {
		return nil, fmt.Errorf("p2p dial: %w", err)
	}
	conn := &Conn{Conn: nconn, tid: cleanTid(tid), nconn: nconn, info: info}
	if opts.OnPeerConnected != nil {
		opts.OnPeerConnected(conn)
	}
	return conn, nil
}
