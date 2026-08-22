package apps

// SOCKS5 隧道侧留在 internal 的编排胶水（ADR-0006）：BIND 共享监听器的
// 跨会话单例、DNS UDP→TCP 旁路实现、以及依赖 termout/AppNetcatConfig 的
// 代理配置解析。上游是 mux.go/s5s/nc 的会话组装点；下游是 pkg/socks5 的
// 原语（socks5.BindManager、DNSForwardHook、socks5.ProxyClientConfig）；不变量：本文件
// 不得承载协议原语本体，只做单例持有与配置组装。

import (
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

// globalBindManager 是包内跨会话的共享监听器管理器（故意共享状态，与
// GlobalPortRegistry 同族）：同一进程内并发 SOCKS5 会话按 本地IP:端口
// 复用同一条 UDP 出口监听，避免端口耗尽；仅 apps 包内可见。
var globalBindManager = socks5.NewBindManager()

// forwardDNSOverTCP 将一个 UDP DNS 查询通过 TCP 转发到 config.DNSForwardAddr，
// 并将响应封装为 SOCKS5 UDP 帧写回 tunnel，源地址伪装成客户端原本查询的 queriedHost:queriedPort。
func forwardDNSOverTCP(config *socks5.Socks5uConfig, payload []byte, queriedHost string, queriedPort int, timeout time.Duration, writeFrame func([]byte)) {
	var conn net.Conn
	var err error
	if config.TunnelUpstreamConfig != nil {
		// 通过 upstream proxy 建立 TCP 连接（HTTP CONNECT / SOCKS5 TCP 均支持）
		pc, pcErr := socks5.NewProxyClient(config.TunnelUpstreamConfig)
		if pcErr != nil {
			config.Logger.Printf("DNS TCP: create upstream proxy client failed: %v", pcErr)
			return
		}
		conn, err = pc.DialTimeout("tcp", config.DNSForwardAddr, timeout)
	} else {
		conn, err = net.DialTimeout("tcp", config.DNSForwardAddr, timeout)
	}
	if err != nil {
		config.Logger.Printf("DNS TCP dial to %s failed: %v", config.DNSForwardAddr, err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	// TCP DNS: 2-byte 长度前缀 + DNS message
	sendBuf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(sendBuf[:2], uint16(len(payload)))
	copy(sendBuf[2:], payload)
	if _, err := conn.Write(sendBuf); err != nil {
		config.Logger.Printf("DNS TCP write to %s failed: %v", config.DNSForwardAddr, err)
		return
	}

	// 读响应长度
	var respLenBuf [2]byte
	if _, err := io.ReadFull(conn, respLenBuf[:]); err != nil {
		config.Logger.Printf("DNS TCP read length from %s failed: %v", config.DNSForwardAddr, err)
		return
	}
	respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
	if respLen == 0 {
		return
	}

	// 读响应体
	dnsResp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, dnsResp); err != nil {
		config.Logger.Printf("DNS TCP read response from %s failed: %v", config.DNSForwardAddr, err)
		return
	}

	// 构建 SOCKS5 UDP 帧：源地址 = 客户端原来查询的 IP:port（让客户端 DNS 栈接受此响应）
	frameBuf := make([]byte, 2+1+1+1+1+16+2+len(dnsResp)) // 足够大
	off := 2
	frameBuf[off] = socks5.SOCKS5_UDP_RSV >> 8
	frameBuf[off+1] = socks5.SOCKS5_UDP_RSV & 0xFF
	frameBuf[off+2] = socks5.SOCKS5_UDP_FRAG
	off += 3

	srcIP := net.ParseIP(queriedHost)
	if srcIP == nil {
		// 域名（理论上 DNS 目标一般是 IP，此处保底处理）
		domainBytes := []byte(queriedHost)
		frameBuf[off] = socks5.ATYP_DOMAINNAME
		off++
		frameBuf[off] = byte(len(domainBytes))
		off++
		off += copy(frameBuf[off:], domainBytes)
	} else if ipv4 := srcIP.To4(); ipv4 != nil {
		frameBuf[off] = socks5.ATYP_IPV4
		off++
		off += copy(frameBuf[off:], ipv4)
	} else {
		frameBuf[off] = socks5.ATYP_IPV6
		off++
		off += copy(frameBuf[off:], srcIP.To16())
	}
	frameBuf[off] = byte(queriedPort >> 8)
	frameBuf[off+1] = byte(queriedPort & 0xFF)
	off += 2
	off += copy(frameBuf[off:], dnsResp)

	packetLen := off - 2
	binary.BigEndian.PutUint16(frameBuf[:2], uint16(packetLen))
	writeFrame(frameBuf[:off])
}
