package apps

// SOCKS5 中继适配器（gonc 侧）：把本侧的 SOCKS5 UDP 会话拨号适配为库的
// 中继拨号器缝（p2p.RelayDialer）。库不感知任何具体中继协议——SOCKS5
// 只是这道缝在 gonc 侧的实现（见 CONTEXT.md「中继拨号器」、ADR 0014）。

import (
	"context"
	"errors"
	"net"
)

// errNoRelayConfig 中继配置不可用（协议/地址为空）却被要求拨号的哨兵。
var errNoRelayConfig = errors.New("socks5 relay: no usable relay config")

// socks5RelayDialer SOCKS5 中继拨号器：经 SOCKS5 代理的 UDP ASSOCIATE
// 建立中继包传输通道。config 须为可用形态（协议 socks5 且地址非空），
// 否则 DialPacketConn 报错——由调用方（P2P 编排）在无中继配置时不注入。
type socks5RelayDialer struct {
	cfg *ProxyClientConfig
}

// DialPacketConn 实现 p2p.RelayDialer：经 SOCKS5 代理建立 UDP 会话。
// 返回的通道实现 deadline 族方法（SOCKS5 UDP 客户端为 *net.UDPConn
// 底座，满足执行器打断共享通道读循环的契约）。
func (d *socks5RelayDialer) DialPacketConn(ctx context.Context) (net.PacketConn, error) {
	pc, err := CreateSocks5UDPClient(d.cfg)
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errNoRelayConfig
	}
	return pc, nil
}
