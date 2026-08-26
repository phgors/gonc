package p2p

// 中继拨号器（relay dialer）通用缝：穿透失败时为双方转发流量的中继
// 抽象。库不感知任何具体中继协议——实现方在此缝下等价（gonc 侧注入
// 现有实现，未来的 TURN 类实现走同一道缝，见 CONTEXT.md「中继拨号器」
// 与 ADR 0014）。

import (
	"context"
	"net"
)

// RelayDialer 中继拨号器：经中继建立一条包传输通道（PacketConn），
// 供探测与打洞在中继形态下复用。返回的通道归调用方所有：未承载最终
// 连接时由调用方关闭（未用即关契约，见 establish）。
type RelayDialer interface {
	// DialPacketConn 经中继建立一条包传输通道；ctx 携带取消与超时。
	// 契约：返回的通道必须支持 deadline 族方法（SetReadDeadline 等，
	// net.PacketConn 之外的能力）——执行器对共享中继通道以过期
	// deadline 打断阻塞读循环，纯接口形态的实现在此会挂死探测循环。
	DialPacketConn(ctx context.Context) (net.PacketConn, error)
}
