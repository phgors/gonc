package apps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v3/internal/acl"
)

// SOCKS5 协议层：协议常量、握手/请求/响应解析、PROXY protocol v2 头；
// 隧道与独立服务端两种形态共用的服务端侧协议面。

// SOCKS5 协议常量
const (
	SOCKS5_VERSION = 0x05 // 协议版本
	// 命令码
	CMD_CONNECT       = 0x01 // TCP CONNECT
	CMD_BIND          = 0x02 // TCP BIND
	CMD_UDP_ASSOCIATE = 0x03 // UDP ASSOCIATE

	// UDP 代理相关常量
	SOCKS5_UDP_RSV  = 0x0000 // SOCKS5 UDP 头的保留字段
	SOCKS5_UDP_FRAG = 0x00   // 分片序号（不支持分片，恒为 0）

	// 地址类型
	ATYP_IPV4       = 0x01
	ATYP_DOMAINNAME = 0x03
	ATYP_IPV6       = 0x04

	// 响应状态码
	REP_SUCCEEDED                  = 0x00
	REP_GENERAL_SOCKS_SERVER_FAIL  = 0x01
	REP_CONNECTION_NOT_ALLOWED     = 0x02
	REP_NETWORK_UNREACHABLE        = 0x03
	REP_HOST_UNREACHABLE           = 0x04
	REP_CONNECTION_REFUSED         = 0x05
	REP_TTL_EXPIRED                = 0x06
	REP_COMMAND_NOT_SUPPORTED      = 0x07
	REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

	// 认证方法
	AUTH_NO_AUTH               = 0x00
	AUTH_USERNAME_PASSWORD     = 0x02
	AUTH_NO_ACCEPTABLE_METHODS = 0xFF
	// 用户名/密码认证状态
	AUTH_STATUS_SUCCESS byte = 0x00 // 认证成功
	AUTH_STATUS_FAILURE byte = 0x01 // 认证失败

	// 隧道请求前缀
	TUNNEL_REQ_TCP = "tcp://"
	TUNNEL_REQ_UDP = "udp://"
)

// SOCKS5 UDP 数据报帧错误：空帧（调用方跳过）与超长帧（2 字节前缀装不下）。
var (
	errSocks5UDPFrameEmpty    = errors.New("socks5 UDP frame: empty datagram")
	errSocks5UDPFrameOversize = errors.New("socks5 UDP frame: datagram exceeds 65535 bytes")
)

// socks5UDPHeader 是解析后的 SOCKS5 UDP 数据报报头。
type socks5UDPHeader struct {
	Frag     byte   // 分片号（协议不支持分片；非 0 的处置——客户端告警放行、服务端丢弃——归调用点）
	Host     string // 主机：IP 已格式化为字符串；域名保留原文
	Port     int    // 端口
	DataOff  int    // 数据段在数据报内的起始偏移
	IsDomain bool   // Host 来自 ATYP_DOMAINNAME（客户端侧据此包装 NameUDPAddr）
}

// parseSocks5UDPDatagram 解析 SOCKS5 UDP 数据报头
// （RSV×2, FRAG, ATYP, DST.ADDR, DST.PORT）。
//
// 上游: Socks5UDPPacketConn.ReadFrom（客户端）、handleDirectUDPAssociate
//
//	与 handleRemoteUDPAssociate（独立服务端/隧道两种形态）
//
// 下游: 调用点按自身语义处置（客户端截断进调用方缓冲、服务端静默丢弃）
// 不变量: 只做纯解析——长度不足或 ATYP 未知即报错，不截断、不丢弃
func parseSocks5UDPDatagram(packet []byte) (socks5UDPHeader, error) {
	n := len(packet)
	if n < 10 { // IPv4 的最小报头长度，同时挡住更短的域名/IPv6 残包
		return socks5UDPHeader{}, fmt.Errorf("malformed SOCKS5 UDP datagram (too short): %d bytes", n)
	}
	h := socks5UDPHeader{Frag: packet[2]}
	switch atyp := packet[3]; atyp {
	case ATYP_IPV4:
		h.Host = net.IPv4(packet[4], packet[5], packet[6], packet[7]).String()
		h.Port = int(packet[8])<<8 | int(packet[9])
		h.DataOff = 10
	case ATYP_DOMAINNAME:
		domainLen := int(packet[4])
		if n < 5+domainLen+2 {
			return socks5UDPHeader{}, fmt.Errorf("malformed domain SOCKS5 UDP datagram (short data)")
		}
		h.Host = string(packet[5 : 5+domainLen])
		h.Port = int(packet[5+domainLen])<<8 | int(packet[5+domainLen+1])
		h.DataOff = 5 + domainLen + 2
		h.IsDomain = true
	case ATYP_IPV6:
		if n < 22 {
			return socks5UDPHeader{}, fmt.Errorf("malformed IPv6 SOCKS5 UDP datagram")
		}
		h.Host = net.IP(packet[4:20]).String()
		h.Port = int(packet[20])<<8 | int(packet[21])
		h.DataOff = 22
	default:
		return socks5UDPHeader{}, fmt.Errorf("unsupported ATYP in SOCKS5 UDP datagram: %d", atyp)
	}
	return h, nil
}

// buildSocks5UDPDatagramHeader 在 buf[off:] 处原地写入 SOCKS5 UDP 报头
// （RSV×2, FRAG=0, ATYP, DST.ADDR, DST.PORT），返回写后的偏移；host 可为
// IP 字符串或域名（ATYP 判定经 parseHostPortToSocksAddr 单一来源）。
//
// 上游: Socks5UDPPacketConn.WriteTo（客户端目标头）、handleDirectUDPAssociate
//
//	与 handleRemoteUDPAssociate 的响应头拼装
//
// 下游: parseHostPortToSocksAddr
// 不变量: 只写报头不附带数据段（数据由调用点续接到返回的偏移之后）
func buildSocks5UDPDatagramHeader(buf []byte, off int, host string, port int) (int, error) {
	addrBytes, atyp, err := parseHostPortToSocksAddr(host)
	if err != nil {
		return off, err
	}
	buf[off] = SOCKS5_UDP_RSV >> 8
	buf[off+1] = SOCKS5_UDP_RSV & 0xFF
	buf[off+2] = SOCKS5_UDP_FRAG
	buf[off+3] = atyp
	off += 4
	off += copy(buf[off:], addrBytes)
	buf[off] = byte(port >> 8)
	buf[off+1] = byte(port & 0xFF)
	return off + 2, nil
}

// parseHostPortToSocksAddr 将主机名转换为 SOCKS 地址字节和 ATYP
// （IP 按 v4/v6 编码，域名带 1 字节长度前缀）。
func parseHostPortToSocksAddr(host string) ([]byte, byte, error) {
	ip := net.ParseIP(host)
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4, ATYP_IPV4, nil
	}
	if ipv6 := ip.To16(); ipv6 != nil {
		return ipv6, ATYP_IPV6, nil
	}

	// 域名
	if len(host) > 255 {
		return nil, 0, fmt.Errorf("domain name too long: %s", host)
	}
	addrBytes := make([]byte, 1+len(host))
	addrBytes[0] = byte(len(host))
	copy(addrBytes[1:], host)
	return addrBytes, ATYP_DOMAINNAME, nil
}

// readSocks5UDPFrame 从 stream 读取一个 [2字节大端长度][SOCKS5 UDP 数据报]
// 帧，数据报落在 bodyBuf，返回其长度。空帧返回 errSocks5UDPFrameEmpty
// （调用方跳过即可）；长度超过 bodyBuf 返回 errSocks5UDPFrameOversize
// （协议失步，调用方应断流）；IO 错误原样上抛（超时/关闭由调用点分类）。
//
// 上游: handleLocalUDPToTunnel / handleRemoteUDPAssociate 的隧道读循环
// 下游: 调用点解析 SOCKS5 UDP 报头或直送客户端
// 不变量: 成功返回时 bodyBuf[:n] 恰为一帧
func readSocks5UDPFrame(stream io.Reader, prefix []byte, bodyBuf []byte) (int, error) {
	if _, err := io.ReadFull(stream, prefix[:2]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(prefix[:2]))
	if n == 0 {
		return 0, errSocks5UDPFrameEmpty
	}
	if n > len(bodyBuf) {
		return 0, errSocks5UDPFrameOversize
	}
	if _, err := io.ReadFull(stream, bodyBuf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// writeSocks5UDPFrame 把 frameBuf[2:2+n] 处已就位的数据报冠以 2 字节大端
// 长度前缀后整帧写出。n 超 65535 返回 errSocks5UDPFrameOversize（调用方
// 丢弃该包继续）；IO 错误原样上抛（调用方断流退出）。
//
// 上游: handleLocalUDPToTunnel / handleRemoteUDPAssociate 的隧道写循环
// 下游: tunnelStream（mux stream）
// 不变量: 单次 Write 写出完整帧（读侧一次成帧即完整）
func writeSocks5UDPFrame(stream io.Writer, frameBuf []byte, n int) error {
	if n > 65535 {
		return errSocks5UDPFrameOversize
	}
	binary.BigEndian.PutUint16(frameBuf[0:2], uint16(n))
	_, err := stream.Write(frameBuf[:2+n])
	return err
}

// Socks5AuthConfig 用于配置 SOCKS5 服务器的行为，包括认证
type Socks5AuthConfig struct {
	// AuthenticateUser 是一个函数，用于验证用户名和密码。
	// 如果配置为 nil，则表示服务器不要求用户密码认证。
	// 如果非 nil，服务器将要求客户端进行用户密码认证。
	AuthenticateUser func(username, password string) bool
}

// isExpectedNetClose 判断错误是否为连接的正常关闭（EOF/已关闭）。
func isExpectedNetClose(err error) bool {
	if err == nil {
		return false
	}
	return err == io.EOF ||
		errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "use of closed network connection")
}

// Socks5uConfig 是隧道内 SOCKS5（socks5u）服务端的运行配置：鉴权、
// 出站约束（ACL/本地绑定）、PROXY 头协商与上游/DNS 转发。
//
// 三种部署形态各取字段子集（历史上三处内联构造无属主、「哪个形态设
// 哪个字段」的知识散在调用点，现按注释纪律落于字段契约）：
// :s5s 独立服务端（proxyserver） / link 本地监听（runLinkListener） /
// linkagent 远端流（startRemoteStreamAcceptLoop）。
type Socks5uConfig struct {
	Logger   *log.Logger
	Username string // 用户名/密码鉴权（留空即免鉴权）——:s5s 与 link 本地监听设
	Password string
	// ServerIP 对外通告的服务器地址（BIND/UDP ASSOCIATE）——仅 :s5s 设
	ServerIP string
	// Localbind 出站连接的本地源地址清单——:s5s 直取配置、linkagent
	// 远端流按逗号拆分注入、link 本地监听不设（出站走 R 侧）
	Localbind  []string
	AccessCtrl *acl.ACL
	// ExpectProxyHeader：若为 true，从 mux stream 收到 OK 之后会先读取一个完整的
	// PROXY v2 头部（用于解析源/目的地址记日志），并原样转发到 targetConn。
	// 仅 linkagent 远端流形态设（握手期协商出对端 listener 开启 pp=v2）。
	ExpectProxyHeader bool

	// Outbound 上游链拨号器——仅 :s5s 上游链形态（-x）设，且仅 CONNECT
	// 消费（裁决在 handleDirectTCPConnect）；隧道两形态恒 nil。
	Outbound Dialer
}

// Socks5Request 是解析后的 SOCKS5 请求（命令与目标）。
type Socks5Request struct {
	Command string // CONNECT / BIND / UDP
	Host    string
	Port    int
}

const (
	ListenerIdleTimeout = 30 * time.Second // 监听器空闲超时时间（没人领连接就关闭）
)

// sendSocks5AuthResponse 发送 SOCKS5 用户名/密码认证阶段的响应
func sendSocks5AuthResponse(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{0x01, status})
	return err
}

// handleSocks5Handshake 处理 SOCKS5 握手阶段
func handleSocks5Handshake(conn net.Conn, authconfig *Socks5AuthConfig) error {
	buf := make([]byte, 256)

	// 1. 读取 VER (版本) 和 NMETHODS (方法数量)
	_, err := io.ReadFull(conn, buf[:2])
	if err != nil {
		return fmt.Errorf("read VER and NMETHODS error: %w", err)
	}
	ver := buf[0]
	nMethods := int(buf[1])

	if ver != SOCKS5_VERSION {
		return fmt.Errorf("unsupported SOCKS version: %d", ver)
	}

	// 2. 读取客户端支持的 METHODS (认证方法列表)
	methodsBuf := make([]byte, nMethods)
	_, err = io.ReadFull(conn, methodsBuf)
	if err != nil {
		return fmt.Errorf("read METHODS error: %w", err)
	}

	// 3. 选择服务器偏好的认证方法
	var chosenMethod byte = 0xFF // 默认：无可用方法

	// 检查服务器是否要求认证
	if authconfig.AuthenticateUser != nil {
		// 服务器要求认证，优先选择 USERNAME/PASSWORD
		for _, method := range methodsBuf {
			if method == AUTH_USERNAME_PASSWORD {
				chosenMethod = AUTH_USERNAME_PASSWORD
				break
			}
		}
		if chosenMethod == 0xFF {
			// 客户端没有提供 USERNAME/PASSWORD 方法，但服务器要求认证
			// 发送 0xFF 回应表示没有可接受的方法
			_, writeErr := conn.Write([]byte{SOCKS5_VERSION, 0xFF})
			if writeErr != nil {
				return fmt.Errorf("failed to send no acceptable methods response: %w", writeErr)
			}
			return fmt.Errorf("authentication required by server, but client did not offer USERNAME/PASSWORD method")
		}
	} else {
		// 服务器不要求认证，优先选择 NO AUTHENTICATION REQUIRED
		for _, method := range methodsBuf {
			if method == AUTH_NO_AUTH {
				chosenMethod = AUTH_NO_AUTH
				break
			}
		}
		if chosenMethod == 0xFF {
			// 客户端没有提供 NO AUTHENTICATION REQUIRED 方法，但服务器不要求认证
			// 理论上客户端总会提供 0x00，但为了健壮性，如果没找到也报错
			_, writeErr := conn.Write([]byte{SOCKS5_VERSION, 0xFF})
			if writeErr != nil {
				return fmt.Errorf("failed to send no acceptable methods response: %w", writeErr)
			}
			return fmt.Errorf("no acceptable authentication methods offered by client (expected NO AUTHENTICATION REQUIRED)")
		}
	}

	// 4. 向客户端发送方法选择响应 (VER, CHOSEN_METHOD)
	_, err = conn.Write([]byte{SOCKS5_VERSION, chosenMethod})
	if err != nil {
		return fmt.Errorf("send method selection response error: %w", err)
	}

	// 5. 如果选择了 USERNAME/PASSWORD 认证，则进行认证子协商
	if chosenMethod == AUTH_USERNAME_PASSWORD {
		// 读取认证子协商的 VER (版本，应为 0x01)
		_, err := io.ReadFull(conn, buf[:1])
		if err != nil {
			return fmt.Errorf("read auth sub-negotiation VER error: %w", err)
		}
		authVer := buf[0]
		if authVer != 0x01 {
			sendSocks5AuthResponse(conn, AUTH_STATUS_FAILURE)
			return fmt.Errorf("unsupported authentication sub-negotiation version: %d", authVer)
		}

		// 读取 ULEN (用户名长度)
		_, err = io.ReadFull(conn, buf[:1])
		if err != nil {
			return fmt.Errorf("read ULEN error: %w", err)
		}
		uLen := int(buf[0])

		// 读取 UNAME (用户名)
		usernameBuf := make([]byte, uLen)
		_, err = io.ReadFull(conn, usernameBuf)
		if err != nil {
			return fmt.Errorf("read UNAME error: %w", err)
		}
		username := string(usernameBuf)

		// 读取 PLEN (密码长度)
		_, err = io.ReadFull(conn, buf[:1])
		if err != nil {
			return fmt.Errorf("read PLEN error: %w", err)
		}
		pLen := int(buf[0])

		// 读取 PASSWD (密码)
		passwordBuf := make([]byte, pLen)
		_, err = io.ReadFull(conn, passwordBuf)
		if err != nil {
			return fmt.Errorf("read PASSWD error: %w", err)
		}
		password := string(passwordBuf)

		// --- 执行用户认证逻辑 ---
		if !authconfig.AuthenticateUser(username, password) { // 使用配置中提供的认证函数
			sendSocks5AuthResponse(conn, AUTH_STATUS_FAILURE)
			return fmt.Errorf("authentication failed for user: %s", username)
		}

		// 认证成功，发送认证成功响应
		sendSocks5AuthResponse(conn, AUTH_STATUS_SUCCESS)
	}

	return nil
}

// handleSocks5Request 处理 SOCKS5 请求阶段
func handleSocks5Request(clientConn net.Conn) (*Socks5Request, error) {
	buf := make([]byte, 300)

	_, err := io.ReadFull(clientConn, buf[:4])
	if err != nil {
		return nil, fmt.Errorf("read VER, CMD, RSV, ATYP error: %w", err)
	}
	ver := buf[0]
	cmd := buf[1]
	// rsv := buf[2] // 0x00
	atyp := buf[3]

	if ver != SOCKS5_VERSION {
		return nil, fmt.Errorf("unsupported SOCKS version in request: %d", ver)
	}

	var host string
	var port int

	switch atyp {
	case ATYP_IPV4:
		_, err := io.ReadFull(clientConn, buf[:4])
		if err != nil {
			return nil, fmt.Errorf("read IPv4 address error: %w", err)
		}
		host = net.IPv4(buf[0], buf[1], buf[2], buf[3]).String()

		_, err = io.ReadFull(clientConn, buf[:2])
		if err != nil {
			return nil, fmt.Errorf("read port error: %w", err)
		}
		port = int(buf[0])<<8 | int(buf[1])
	case ATYP_DOMAINNAME:
		_, err := io.ReadFull(clientConn, buf[:1])
		if err != nil {
			return nil, fmt.Errorf("read domain length error: %w", err)
		}
		domainLen := int(buf[0])

		_, err = io.ReadFull(clientConn, buf[:domainLen])
		if err != nil {
			return nil, fmt.Errorf("read domain name error: %w", err)
		}
		host = string(buf[:domainLen])

		_, err = io.ReadFull(clientConn, buf[:2])
		if err != nil {
			return nil, fmt.Errorf("read port error: %w", err)
		}
		port = int(buf[0])<<8 | int(buf[1])
	case ATYP_IPV6:
		_, err := io.ReadFull(clientConn, buf[:16])
		if err != nil {
			return nil, fmt.Errorf("read IPv6 address error: %w", err)
		}
		host = net.IP(buf[:16]).String()

		_, err = io.ReadFull(clientConn, buf[:2])
		if err != nil {
			return nil, fmt.Errorf("read port error: %w", err)
		}
		port = int(buf[0])<<8 | int(buf[1])
	default:
		sendSocks5Response(clientConn, REP_ADDRESS_TYPE_NOT_SUPPORTED, "0.0.0.0", 0)
		return nil, fmt.Errorf("unsupported address type: %d", atyp)
	}

	switch cmd {
	case CMD_CONNECT:
		return &Socks5Request{
			Command: "CONNECT",
			Host:    host,
			Port:    port,
		}, nil
	case CMD_BIND:
		return &Socks5Request{
			Command: "BIND",
			Host:    host,
			Port:    port,
		}, nil
	case CMD_UDP_ASSOCIATE:
		return &Socks5Request{
			Command: "UDP",
			Host:    host,
			Port:    port,
		}, nil
	default:
		sendSocks5Response(clientConn, REP_COMMAND_NOT_SUPPORTED, "0.0.0.0", 0)
		return nil, fmt.Errorf("unsupported command: %d", cmd)
	}
}

// sendSocks5Response 发送 SOCKS5 响应
func sendSocks5Response(conn net.Conn, rep byte, bindAddr string, bindPort int) error {
	addr := net.ParseIP(bindAddr)
	var atyp byte
	var bndAddrBytes []byte

	if ipv4 := addr.To4(); ipv4 != nil {
		atyp = ATYP_IPV4
		bndAddrBytes = ipv4
	} else if ipv6 := addr.To16(); ipv6 != nil {
		atyp = ATYP_IPV6
		bndAddrBytes = ipv6
	} else {
		atyp = ATYP_IPV4
		bndAddrBytes = []byte{0, 0, 0, 0} // Default to 0.0.0.0 if cannot parse
	}

	resp := []byte{
		SOCKS5_VERSION,
		rep,  // REP
		0x00, // RSV
		atyp, // ATYP
	}
	resp = append(resp, bndAddrBytes...)
	resp = append(resp, byte(bindPort>>8), byte(bindPort&0xFF))

	_, err := conn.Write(resp)
	if err != nil {
		return fmt.Errorf("write SOCKS5 response error: %w", err)
	}
	return nil
}

// PROXY protocol v2 常量（HAProxy spec）
const (
	proxyV2VerCmdPROXY  byte = 0x21 // v2 + PROXY
	proxyV2FamProtoTCP4 byte = 0x11
	proxyV2FamProtoTCP6 byte = 0x21
	proxyV2MaxBodyLen        = 1024
)

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// BuildProxyV2Header 构造 PROXY v2 PROXY 命令头部。
// 若 src/dst 均为 IPv4 则用 TCP/IPv4 (28 字节)，否则 TCP/IPv6 (52 字节，必要时 v4 映射到 v6)。
func BuildProxyV2Header(src, dst *net.TCPAddr) []byte {
	srcV4 := src.IP.To4()
	dstV4 := dst.IP.To4()
	isV4 := srcV4 != nil && dstV4 != nil

	var size int
	var addrLen uint16
	if isV4 {
		addrLen = 12
		size = 16 + 12
	} else {
		addrLen = 36
		size = 16 + 36
	}

	h := make([]byte, size)
	copy(h[:12], proxyV2Sig)
	h[12] = proxyV2VerCmdPROXY
	if isV4 {
		h[13] = proxyV2FamProtoTCP4
		binary.BigEndian.PutUint16(h[14:16], addrLen)
		copy(h[16:20], srcV4)
		copy(h[20:24], dstV4)
		binary.BigEndian.PutUint16(h[24:26], uint16(src.Port))
		binary.BigEndian.PutUint16(h[26:28], uint16(dst.Port))
	} else {
		h[13] = proxyV2FamProtoTCP6
		binary.BigEndian.PutUint16(h[14:16], addrLen)
		copy(h[16:32], src.IP.To16())
		copy(h[32:48], dst.IP.To16())
		binary.BigEndian.PutUint16(h[48:50], uint16(src.Port))
		binary.BigEndian.PutUint16(h[50:52], uint16(dst.Port))
	}
	return h
}

// BuildProxyV2HeaderFromConns 从一个 accepted client conn 抽出 src/dst 构造头部。
// src 用 c.RemoteAddr()，dst 用 c.LocalAddr()（客户端原本连到的本机 listener 地址）。
func BuildProxyV2HeaderFromConns(c net.Conn) []byte {
	src, _ := c.RemoteAddr().(*net.TCPAddr)
	dst, _ := c.LocalAddr().(*net.TCPAddr)
	if src == nil || dst == nil {
		return nil
	}
	return BuildProxyV2Header(src, dst)
}

// ReadProxyV2Header 从 r 读出完整的 PROXY v2 头部。
// 返回原始字节（用于原样转发给目标）+ 解析出的 src/dst（仅供日志，LOCAL 命令时为 nil）。
func ReadProxyV2Header(r io.Reader) (raw []byte, src, dst *net.TCPAddr, err error) {
	head := make([]byte, 16)
	if _, err = io.ReadFull(r, head); err != nil {
		return nil, nil, nil, fmt.Errorf("read PROXY v2 prefix: %w", err)
	}
	for i := 0; i < 12; i++ {
		if head[i] != proxyV2Sig[i] {
			return nil, nil, nil, fmt.Errorf("invalid PROXY v2 signature")
		}
	}
	verCmd := head[12]
	famProto := head[13]
	length := binary.BigEndian.Uint16(head[14:16])

	if (verCmd >> 4) != 2 {
		return nil, nil, nil, fmt.Errorf("not PROXY v2 (version=%d)", verCmd>>4)
	}
	if length > proxyV2MaxBodyLen {
		return nil, nil, nil, fmt.Errorf("PROXY v2 body too large: %d", length)
	}

	body := make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			return nil, nil, nil, fmt.Errorf("read PROXY v2 body: %w", err)
		}
	}
	raw = append(head, body...)

	cmd := verCmd & 0x0F
	if cmd == 0 { // LOCAL：无地址信息
		return raw, nil, nil, nil
	}
	if cmd != 1 {
		return raw, nil, nil, fmt.Errorf("unsupported PROXY v2 command: %d", cmd)
	}

	family := famProto >> 4
	proto := famProto & 0x0F
	if proto != 1 {
		return raw, nil, nil, fmt.Errorf("unsupported PROXY v2 transport: %d", proto)
	}
	switch family {
	case 1: // IPv4
		if len(body) < 12 {
			return raw, nil, nil, fmt.Errorf("PROXY v2 IPv4 body too short")
		}
		src = &net.TCPAddr{IP: net.IP(body[0:4]), Port: int(binary.BigEndian.Uint16(body[8:10]))}
		dst = &net.TCPAddr{IP: net.IP(body[4:8]), Port: int(binary.BigEndian.Uint16(body[10:12]))}
	case 2: // IPv6
		if len(body) < 36 {
			return raw, nil, nil, fmt.Errorf("PROXY v2 IPv6 body too short")
		}
		src = &net.TCPAddr{IP: net.IP(body[0:16]), Port: int(binary.BigEndian.Uint16(body[32:34]))}
		dst = &net.TCPAddr{IP: net.IP(body[16:32]), Port: int(binary.BigEndian.Uint16(body[34:36]))}
	default:
		return raw, nil, nil, fmt.Errorf("unsupported PROXY v2 family: %d", family)
	}
	return raw, src, dst, nil
}
