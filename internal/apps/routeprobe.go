package apps

import "net"

// 出站路由探针：SOCKS5 各路径经 acl.ResolveAddrWithACL 选址时注入的
// 生产 RouteProbe adapter——acl 只裁决与排序，网络探测归调用方。

// dialUDPRouteProbe 以 UDP connect 探测内核路由（connect 仅做路由判定、
// 不发任何包）；local 为 nil（通配绑定）时返回内核选定的出站 IP。
func dialUDPRouteProbe(local, remote *net.UDPAddr) (net.IP, bool) {
	c, err := net.DialUDP("udp", local, remote)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	if local != nil {
		return local.IP, true
	}
	if udpAddr, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return udpAddr.IP, true
	}
	return nil, true
}
