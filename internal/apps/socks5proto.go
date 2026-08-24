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
type Socks5uConfig struct {
	Logger     *log.Logger
	Username   string // 用户名/密码鉴权（留空即免鉴权）
	Password   string
	ServerIP   string   // 对外通告的服务器地址（BIND/UDP ASSOCIATE）
	Localbind  []string // 出站连接的本地源地址清单
	AccessCtrl *acl.ACL
	// ExpectProxyHeader：若为 true，从 mux stream 收到 OK 之后会先读取一个完整的
	// PROXY v2 头部（用于解析源/目的地址记日志），并原样转发到 targetConn。
	ExpectProxyHeader bool

	//:s5s chained tcp proxy dialer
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

