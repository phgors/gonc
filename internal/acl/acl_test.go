package acl

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
)

func writeTempACL(content string) (string, error) {
	f, err := os.CreateTemp("", "acltest-*.conf")
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, err = f.WriteString(content)
	return f.Name(), err
}

func TestACL_shouldDeny(t *testing.T) {
	// 更新了配置文件，为 deny_outbound 添加了 IP 和 CIDR 规则，
	// 并移除了 '*' 以便能精确测试其他规则。
	conf := `
# 入站拒绝规则
[deny_inbound]
192.168.1.100
10.0.0.0/8
::1
::/0

# 出站拒绝规则 (包含域名和IP)
[deny_outbound]
8.8.8.8
172.16.0.0/12
2001:4860:4860::8888
2001:2222::/32
google.com
*.google-analytics.com
*.baidu.com
!news.baidu.com
`

	path, err := writeTempACL(conf)
	if err != nil {
		t.Fatalf("write temp acl: %v", err)
	}
	defer os.Remove(path)

	acl, err := LoadACL(path)
	if err != nil {
		t.Fatalf("load acl: %v", err)
	}

	tests := []struct {
		address   string
		direction string
		expect    bool
	}{
		// --- 入站测试 (Inbound Tests) ---
		{"192.168.1.100", "inbound", true}, // 精确 IP 匹配
		{"10.1.2.3", "inbound", true},      // CIDR 匹配
		{"127.0.0.1", "inbound", false},    // 不在列表中的 IP
		{"::1", "inbound", true},           // 精确 IPv6 匹配
		{"2001:db8::1", "inbound", true},   // IPv6 CIDR 匹配 (::/0)

		// --- 出站测试 (Outbound Tests) ---
		// 按域名拒绝
		{"google.com", "outbound", true},               // 精确域名匹配
		{"www.google-analytics.com", "outbound", true}, // 后缀通配符匹配
		// 按 IP/CIDR 拒绝
		{"8.8.8.8", "outbound", true},              // 精确 IP 匹配
		{"172.20.1.1", "outbound", true},           // IPv4 CIDR 匹配 (172.16.0.0/12)
		{"2001:4860:4860::8888", "outbound", true}, // 精确 IPv6 匹配
		{"2001:2222:4860::8888", "outbound", true}, // IPv6 CIDR 匹配

		// 允许的出站请求
		{"microsoft.com", "outbound", false}, // 不在列表中的域名
		{"analytics.com", "outbound", false}, // 未匹配后缀通配符
		{"8.8.4.4", "outbound", false},       // 不在列表中的 IP
		{"172.32.0.1", "outbound", false},    // 在 CIDR 范围之外的 IP
		{"2001:db8::2", "outbound", false},   // 不在列表中的 IPv6
		{"www.baidu.com", "outbound", true},
		{"tieba.baidu.com", "outbound", true},
		{"news.baidu.com", "outbound", false},

		// 交叉方向测试 (确保规则不会混淆)
		{"8.8.8.8", "inbound", false},     // 出站规则不影响入站
		{"trusted.com", "inbound", false}, // 域名对入站方向无效
	}

	for _, tt := range tests {
		t.Run(tt.address+"_"+tt.direction, func(t *testing.T) {
			denied := acl.shouldDeny(tt.address, tt.direction)
			if denied != tt.expect {
				t.Errorf("ShouldDeny(%q, %q) = %v; want %v", tt.address, tt.direction, denied, tt.expect)
			}
		})
	}

	tests2 := []struct {
		address   string
		network   string
		direction string
		expect    bool
	}{

		// --- 出站测试 (Outbound Tests) ---
		// 按域名拒绝
		{"turn.cloudflare.com:80", "tcp", "outbound", false},         //
		{"icanhazip.com:80", "tcp6", "outbound", false},              //
		{"2001-2222-1234--8888.nip.io:80", "tcp6", "outbound", true}, //
		{"172.16.1.1.sslip.io:80", "tcp4", "outbound", true},         //
		{"google.com:80", "tcp6", "outbound", true},                  //
		{"8.8.8.8.sslip.io:53", "tcp", "outbound", true},             //

		// 允许的出站请求
		{"microsoft.com:443", "tcp4", "outbound", false}, // 不在列表中的域名
	}

	fakeDNSAddr = startFakeDNSServer(t)

	defaultResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true, // 必须走 Go 解析器，自定义 Dial 才会生效
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", fakeDNSAddr)
		},
	}
	defer func() {
		net.DefaultResolver = defaultResolver
	}()
	for _, tt := range tests2 {
		t.Run(tt.address+"_"+tt.direction, func(t *testing.T) {
			addrStr := ""
			_, rAddr, denied, err := ResolveAddrWithACL(t.Context(), acl, tt.network, nil, tt.address, testRouteProbeOK)
			if rAddr != nil {
				addrStr = rAddr.String()
			}
			if denied != tt.expect {
				t.Errorf("ResolveAddrWithACL(%q, %q) = %v(%s); want %v, err=%v", tt.address, tt.direction, denied, addrStr, tt.expect, err)
			}
			addrStr = ""
			_, rAddr2, denied2, _ := ResolveAddrWithACL(t.Context(), nil, tt.network, nil, tt.address, testRouteProbeOK)
			if rAddr2 != nil {
				addrStr = rAddr2.String()
			}
			if denied2 {
				t.Errorf("ResolveAddrWithACL(%q, %q) = %v(%s); want %v", tt.address, tt.direction, denied2, addrStr, false)
			}
		})
	}

}

// fakeDNSAddr 由 startFakeDNSServer 设置，测试内 net.DefaultResolver 指向它，
// 使域名解析路径不依赖 nip.io/sslip.io 等真实公共 DNS 服务。
var fakeDNSAddr string

// fakeDNSAnswers 把查询名（带尾点、小写）映射到固定 IP。
// A/AAAA 查询按映射 IP 的版本作答，版本不匹配则返回空答案，
// 从而让 tcp/tcp4/tcp6 各自拿到确定的候选地址。
var fakeDNSAnswers = map[string]string{
	"8.8.8.8.sslip.io.":            "8.8.8.8",
	"172.16.1.1.sslip.io.":         "172.16.1.1",
	"2001-2222-1234--8888.nip.io.": "2001:2222:1234::8888",
	"turn.cloudflare.com.":         "1.2.3.4",
	"icanhazip.com.":               "2001:db8::1",
	"microsoft.com.":               "1.2.3.4",
}

func startFakeDNSServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake dns listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := buildFakeDNSResponse(buf[:n]); resp != nil {
				_, _ = conn.WriteTo(resp, addr)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// buildFakeDNSResponse 解析单个 UDP DNS 查询，构造零条或一条答案的响应。
func buildFakeDNSResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 { // QDCOUNT
		return nil
	}
	off := 12
	var labels []string
	for {
		if off >= len(query) {
			return nil
		}
		labelLen := int(query[off])
		if labelLen == 0 {
			off++
			break
		}
		if labelLen > 63 || off+1+labelLen > len(query) {
			return nil
		}
		labels = append(labels, string(query[off+1:off+1+labelLen]))
		off += 1 + labelLen
	}
	if off+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	questionEnd := off + 4
	qname := strings.ToLower(strings.Join(labels, ".") + ".")

	var rdata []byte
	if answer, ok := fakeDNSAnswers[qname]; ok {
		ip := net.ParseIP(answer)
		switch qtype {
		case 1: // A
			if v4 := ip.To4(); v4 != nil {
				rdata = v4
			}
		case 28: // AAAA
			if ip.To4() == nil && ip.To16() != nil {
				rdata = ip.To16()
			}
		}
	}

	resp := make([]byte, 0, questionEnd+28)
	resp = append(resp, query[:12]...)
	resp[2] |= 0x80 // QR
	resp[3] |= 0x80 // RA
	resp = append(resp, query[12:questionEnd]...)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	if rdata != nil {
		rr := make([]byte, 12+len(rdata))
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C) // 指针指向问题区域名
		binary.BigEndian.PutUint16(rr[2:4], qtype)
		binary.BigEndian.PutUint16(rr[4:6], 1) // class IN
		binary.BigEndian.PutUint32(rr[6:10], 0)
		binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
		copy(rr[12:], rdata)
		resp = append(resp, rr...)
		binary.BigEndian.PutUint16(resp[6:8], 1)
	}
	return resp
}
