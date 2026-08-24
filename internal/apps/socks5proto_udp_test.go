package apps

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"testing"

	"github.com/threatexpert/gonc/v3/internal/netx"
)

// ── SOCKS5 UDP 编解码单一来源的方言钉死测试 ─────────────────────────
//
// parse/build/成帧沉进 socks5proto.go 前，客户端（socks5client）、隧道
// 数据面（socks5_tunnel）、独立服务端（proxyserver）各持一份内联拷贝且
// 已漂移。本表钉死统一后的纯解析语义；三消费方的处置方言（客户端截断/
// 报错、服务端丢弃）由 e2e 特征化（s5c/s5s/mux_tunnel 三组 UDP 往返）与
// 下面的 net.Pipe 直驱用例共同钉死。

func ipv4Datagram(frag byte, data []byte) []byte {
	p := []byte{0, 0, frag, ATYP_IPV4, 10, 0, 0, 1, 0x1F, 0x90} // 10.0.0.1:8080
	return append(p, data...)
}

func ipv6Datagram(frag byte, data []byte) []byte {
	p := []byte{0, 0, frag, ATYP_IPV6}
	addr := make([]byte, 16)
	addr[15] = 1 // ::1
	p = append(p, addr...)
	p = append(p, 0x01, 0xBB) // 443
	return append(p, data...)
}

func domainDatagram(frag byte, data []byte) []byte {
	host := "example.com"
	p := []byte{0, 0, frag, ATYP_DOMAINNAME, byte(len(host))}
	p = append(p, host...)
	p = append(p, 0x00, 0x35) // 53
	return append(p, data...)
}

func TestParseSocks5UDPDatagram(t *testing.T) {
	tests := []struct {
		name    string
		packet  []byte
		want    socks5UDPHeader
		wantErr bool
	}{
		{
			name:   "IPv4 报头带数据",
			packet: ipv4Datagram(0, []byte("hello")),
			want:   socks5UDPHeader{Frag: 0, Host: "10.0.0.1", Port: 8080, DataOff: 10},
		},
		{
			name:   "IPv6 报头带数据",
			packet: ipv6Datagram(0, []byte("v6")),
			want:   socks5UDPHeader{Frag: 0, Host: "::1", Port: 443, DataOff: 22},
		},
		{
			name:   "域名报头带数据（IsDomain 保真）",
			packet: domainDatagram(0, []byte("dns")),
			want:   socks5UDPHeader{Frag: 0, Host: "example.com", Port: 53, DataOff: 18, IsDomain: true},
		},
		{
			name:   "FRAG 非 0 只透传不裁决（客户端告警放行/服务端丢弃归调用点）",
			packet: ipv4Datagram(3, []byte("x")),
			want:   socks5UDPHeader{Frag: 3, Host: "10.0.0.1", Port: 8080, DataOff: 10},
		},
		{
			name:    "总长不足 IPv4 最小报头",
			packet:  []byte{0, 0, 0, ATYP_IPV4, 1, 2, 3},
			wantErr: true,
		},
		{
			name:    "IPv6 报头截断",
			packet:  append([]byte{0, 0, 0, ATYP_IPV6}, make([]byte, 11)...),
			wantErr: true,
		},
		{
			name:    "域名声明长度超包（短数据）",
			packet:  []byte{0, 0, 0, ATYP_DOMAINNAME, 50, 'a', 'b'},
			wantErr: true,
		},
		{
			name:    "未知 ATYP",
			packet:  []byte{0, 0, 0, 0x02, 1, 2, 3, 4, 5, 6, 7, 8},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSocks5UDPDatagram(tt.packet)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("期望报错，got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			if data := tt.packet[got.DataOff:]; len(data) > 0 && got.DataOff >= len(tt.packet) {
				t.Fatalf("DataOff %d 越界（包长 %d）", got.DataOff, len(tt.packet))
			}
		})
	}
}

func TestBuildSocks5UDPDatagramHeader(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     int
		want     []byte
		wantErr  bool
	}{
		{
			name: "IPv4",
			host: "10.0.0.1", port: 8080,
			want: []byte{0, 0, 0, ATYP_IPV4, 10, 0, 0, 1, 0x1F, 0x90},
		},
		{
			name: "IPv6",
			host: "::1", port: 443,
			want: append(append([]byte{0, 0, 0, ATYP_IPV6}, append(make([]byte, 15), 1)...), 0x01, 0xBB),
		},
		{
			name: "域名带长度前缀",
			host: "example.com", port: 53,
			want: append([]byte{0, 0, 0, ATYP_DOMAINNAME, 11}, append([]byte("example.com"), 0x00, 0x35)...),
		},
		{
			name: "超长域名拒绝",
			host: string(make([]byte, 256)), port: 53,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := make([]byte, 300)
			off, err := buildSocks5UDPDatagramHeader(buf, 0, tt.host, tt.port)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("期望报错，got %v", buf[:off])
				}
				return
			}
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if !bytes.Equal(buf[:off], tt.want) {
				t.Fatalf("got %v, want %v", buf[:off], tt.want)
			}
		})
	}
}

// TestSocks5UDPDatagramRoundtrip build→parse 往返三种 ATYP 全字段复原。
func TestSocks5UDPDatagramRoundtrip(t *testing.T) {
	for _, tt := range []struct{ name, host string }{
		{"IPv4", "192.168.1.2"},
		{"IPv6", "fe80::1"},
		{"域名", "example.org"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := []byte("roundtrip-payload")
			buf := make([]byte, 64)
			off, err := buildSocks5UDPDatagramHeader(buf, 0, tt.host, 5353)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			off += copy(buf[off:], payload)
			h, err := parseSocks5UDPDatagram(buf[:off])
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if h.Host != tt.host || h.Port != 5353 {
				t.Fatalf("host/port 复原失败: got %s:%d, want %s:5353", h.Host, h.Port, tt.host)
			}
			if !bytes.Equal(buf[h.DataOff:off], payload) {
				t.Fatalf("数据段错位: got %q, want %q", buf[h.DataOff:off], payload)
			}
		})
	}
}

func TestSocks5UDPFrameReadWrite(t *testing.T) {
	t.Run("写读往返", func(t *testing.T) {
		datagram := ipv4Datagram(0, []byte("framed"))
		frameBuf := make([]byte, 2+len(datagram))
		copy(frameBuf[2:], datagram)

		var stream bytes.Buffer
		if err := writeSocks5UDPFrame(&stream, frameBuf, len(datagram)); err != nil {
			t.Fatalf("write: %v", err)
		}
		wantPrefix := []byte{byte(len(datagram) >> 8), byte(len(datagram) & 0xFF)}
		if !bytes.Equal(stream.Bytes()[:2], wantPrefix) {
			t.Fatalf("长度前缀 got %v, want %v", stream.Bytes()[:2], wantPrefix)
		}

		prefix := make([]byte, 2)
		body := make([]byte, 128)
		n, err := readSocks5UDPFrame(&stream, prefix, body)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if n != len(datagram) || !bytes.Equal(body[:n], datagram) {
			t.Fatalf("帧体往返失败: n=%d", n)
		}
	})
	t.Run("空帧哨兵", func(t *testing.T) {
		stream := bytes.NewReader([]byte{0, 0})
		if _, err := readSocks5UDPFrame(stream, make([]byte, 2), make([]byte, 8)); !errors.Is(err, errSocks5UDPFrameEmpty) {
			t.Fatalf("期望 errSocks5UDPFrameEmpty, got %v", err)
		}
	})
	t.Run("读侧超长哨兵", func(t *testing.T) {
		stream := bytes.NewReader([]byte{0, 5})
		if _, err := readSocks5UDPFrame(stream, make([]byte, 2), make([]byte, 4)); !errors.Is(err, errSocks5UDPFrameOversize) {
			t.Fatalf("期望 errSocks5UDPFrameOversize, got %v", err)
		}
	})
	t.Run("写侧超长哨兵（不落一字节）", func(t *testing.T) {
		var stream bytes.Buffer
		frameBuf := make([]byte, 2+70000)
		if err := writeSocks5UDPFrame(&stream, frameBuf, 70000); !errors.Is(err, errSocks5UDPFrameOversize) {
			t.Fatalf("期望 errSocks5UDPFrameOversize, got %v", err)
		}
		if stream.Len() != 0 {
			t.Fatalf("超长帧不应写出任何字节，got %d", stream.Len())
		}
	})
	t.Run("截断流报 io 错", func(t *testing.T) {
		stream := bytes.NewReader([]byte{0, 10, 1, 2})
		if _, err := readSocks5UDPFrame(stream, make([]byte, 2), make([]byte, 16)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("期望 io.ErrUnexpectedEOF, got %v", err)
		}
	})
}

// newPipePacketConn 造一个 net.Pipe 直驱的 Socks5UDPPacketConn：对端
// conn 由测试操纵，可裸测客户端方言（截断/域名保真/畸形上抛/写侧拼装）。
func newPipePacketConn(t *testing.T) (*Socks5UDPPacketConn, net.Conn) {
	t.Helper()
	clientEnd, peerEnd := net.Pipe()
	t.Cleanup(func() {
		clientEnd.Close()
		peerEnd.Close()
	})
	return &Socks5UDPPacketConn{
		client:      &Socks5Client{Config: &ProxyClientConfig{Logger: log.New(io.Discard, "", 0)}},
		localUDPConn: clientEnd,
		readBuf:     make([]byte, 65535),
		writeBuf:    make([]byte, 22+65535),
	}, peerEnd
}

// TestSocks5ClientUDPReadDialect 客户端读方言：IP → *net.UDPAddr、域名 →
// NameUDPAddr 保真、超缓冲截断（net.PacketConn 语义）、畸形包报错上抛。
func TestSocks5ClientUDPReadDialect(t *testing.T) {
	t.Run("IPv4 源地址还原", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		go peer.Write(ipv4Datagram(0, []byte("payload")))
		buf := make([]byte, 64)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok || udpAddr.IP.String() != "10.0.0.1" || udpAddr.Port != 8080 {
			t.Fatalf("源地址 got %#v", addr)
		}
		if string(buf[:n]) != "payload" {
			t.Fatalf("数据 got %q", buf[:n])
		}
	})
	t.Run("域名源地址 NameUDPAddr 保真", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		go peer.Write(domainDatagram(0, []byte("q")))
		n, addr, err := pc.ReadFrom(make([]byte, 64))
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if n != 1 {
			t.Fatalf("数据长度 got %d", n)
		}
		nameAddr, ok := addr.(*netx.NameUDPAddr)
		if !ok || nameAddr.Address != "example.com:53" {
			t.Fatalf("源地址 got %#v", addr)
		}
	})
	t.Run("超缓冲截断", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		go peer.Write(ipv4Datagram(0, []byte("0123456789")))
		buf := make([]byte, 4)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if n != 4 || string(buf) != "0123" {
			t.Fatalf("截断语义 got n=%d %q", n, buf)
		}
	})
	t.Run("畸形包报错上抛", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		go peer.Write([]byte{0, 0, 0, ATYP_IPV4, 1, 2})
		if _, _, err := pc.ReadFrom(make([]byte, 64)); err == nil {
			t.Fatal("畸形包应报错")
		}
	})
}

// TestSocks5ClientUDPWriteDialect 客户端写方言：目标地址拼装 RSV/FRAG/
// ATYP/ADDR/PORT 后续接数据，UDPAddr 与 NameUDPAddr 目标均可。
func TestSocks5ClientUDPWriteDialect(t *testing.T) {
	t.Run("UDPAddr 目标", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		want := ipv4Datagram(0, []byte("out"))
		go func() {
			pc.WriteTo([]byte("out"), &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 8080})
		}()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil {
			t.Fatalf("read wire: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("线上报文 got %v, want %v", got, want)
		}
	})
	t.Run("NameUDPAddr 目标走域名 ATYP", func(t *testing.T) {
		pc, peer := newPipePacketConn(t)
		want := domainDatagram(0, []byte("dns"))
		go func() {
			pc.WriteTo([]byte("dns"), &netx.NameUDPAddr{Net: "name", Address: net.JoinHostPort("example.com", strconv.Itoa(53))})
		}()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil {
			t.Fatalf("read wire: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("线上报文 got %v, want %v", got, want)
		}
	})
}
