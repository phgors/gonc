package apps

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
)


// SOCKS5 客户端：完整客户端协议（DialTimeout/BIND 反向/UDP ASSOCIATE
// PacketConn），供 :s5c、中继回退与 socks5u 上游消费。

// SOCKS5 客户端结构体
type Socks5Client struct {
	Config *ProxyClientConfig
}

// NewSocks5Client 创建一个新的 SOCKS5 客户端实例
func NewSocks5Client(config *ProxyClientConfig) *Socks5Client {
	return &Socks5Client{
		Config: config,
	}
}

// socks5Handshake 执行 SOCKS5 握手和认证
func (c *Socks5Client) socks5Handshake(conn net.Conn) error {
	// 1. 发送方法选择报文
	var methods []byte
	if c.Config.User != "" && c.Config.Pass != "" {
		methods = []byte{AUTH_USERNAME_PASSWORD} // 支持用户名/密码认证
	} else {
		methods = []byte{AUTH_NO_AUTH} // 只支持无认证
	}

	req := []byte{SOCKS5_VERSION, byte(len(methods))}
	req = append(req, methods...)
	_, err := conn.Write(req)
	if err != nil {
		return fmt.Errorf("send method selection error: %w", err)
	}

	// 2. 读取方法选择响应
	resp := make([]byte, 2)
	_, err = io.ReadFull(conn, resp)
	if err != nil {
		return fmt.Errorf("read method selection response error: %w", err)
	}
	if resp[0] != SOCKS5_VERSION {
		return fmt.Errorf("unsupported SOCKS version in handshake response: %d", resp[0])
	}
	chosenMethod := resp[1]

	if chosenMethod == AUTH_NO_ACCEPTABLE_METHODS {
		return fmt.Errorf("SOCKS5 server: no acceptable authentication methods")
	}

	// 3. 处理认证子协商
	if chosenMethod == AUTH_USERNAME_PASSWORD {
		if c.Config.User == "" || c.Config.Pass == "" {
			return fmt.Errorf("SOCKS5 server requires authentication, but no credentials provided")
		}

		// 发送用户名/密码认证报文
		// VER(1) | ULEN(1) | UNAME(ULEN) | PLEN(1) | PASSWD(PLEN)
		authReq := []byte{0x01} // Auth subnegotiation version
		authReq = append(authReq, byte(len(c.Config.User)))
		authReq = append(authReq, []byte(c.Config.User)...)
		authReq = append(authReq, byte(len(c.Config.Pass)))
		authReq = append(authReq, []byte(c.Config.Pass)...)

		_, err := conn.Write(authReq)
		if err != nil {
			return fmt.Errorf("send username/password auth request error: %w", err)
		}

		// 读取认证响应
		// VER(1) | STATUS(1)
		authResp := make([]byte, 2)
		_, err = io.ReadFull(conn, authResp)
		if err != nil {
			return fmt.Errorf("read username/password auth response error: %w", err)
		}
		if authResp[0] != 0x01 { // Auth subnegotiation version
			return fmt.Errorf("unsupported auth subnegotiation version: %d", authResp[0])
		}
		if authResp[1] != 0x00 { // Status: 0x00 for success
			return fmt.Errorf("username/password authentication failed: status %d", authResp[1])
		}
		//c.Config.Logger.Println("SOCKS5 username/password authentication successful.")
	} else if chosenMethod != AUTH_NO_AUTH {
		return fmt.Errorf("unsupported authentication method chosen by server: %d", chosenMethod)
	}
	//config.Logger.Println("SOCKS5 handshake and authentication completed.")
	return nil
}

// sendSocks5RequestHeader 构建并发送 SOCKS5 请求头
func sendSocks5RequestHeader(conn net.Conn, cmd byte, host string, port int) ([]byte, error) {
	addrBytes, atyp, err := parseHostPortToSocksAddr(host)
	if err != nil {
		return nil, fmt.Errorf("parse host/port error: %w", err)
	}

	// SOCKS5 请求报文: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := []byte{
		SOCKS5_VERSION,
		cmd,
		0x00, // RSV
		atyp, // ATYP
	}
	req = append(req, addrBytes...)
	req = append(req, byte(port>>8), byte(port&0xFF))

	_, err = conn.Write(req)
	if err != nil {
		return nil, fmt.Errorf("send SOCKS5 request header error: %w", err)
	}

	return req, nil
}

// readSocks5Response 读取并解析 SOCKS5 响应
func readSocks5Response(conn net.Conn) (*net.TCPAddr, error) {
	resp := make([]byte, 300)             // 标准响应足够容纳
	_, err := io.ReadFull(conn, resp[:4]) // 读 VER、REP、RSV、ATYP
	if err != nil {
		return nil, fmt.Errorf("read SOCKS5 response header error: %w", err)
	}
	if resp[0] != SOCKS5_VERSION {
		return nil, fmt.Errorf("unsupported SOCKS version in response: %d", resp[0])
	}
	if resp[1] != REP_SUCCEEDED {
		return nil, fmt.Errorf("SOCKS5 request failed: %s", socks5ReplyCodeToString(resp[1]))
	}

	atyp := resp[3]
	var bndIP net.IP
	var bndPort int
	offset := 4

	switch atyp {
	case ATYP_IPV4:
		_, err := io.ReadFull(conn, resp[offset:offset+4])
		if err != nil {
			return nil, fmt.Errorf("read BND.ADDR (IPv4) error: %w", err)
		}
		bndIP = net.IPv4(resp[offset], resp[offset+1], resp[offset+2], resp[offset+3])
		offset += 4

	case ATYP_DOMAINNAME: // BND.ADDR 通常是 IP，但协议允许域名
		_, err := io.ReadFull(conn, resp[offset:offset+1])
		if err != nil {
			return nil, fmt.Errorf("read BND.ADDR (domain length) error: %w", err)
		}
		domainLen := int(resp[offset])
		if domainLen <= 0 || domainLen > 255 {
			return nil, fmt.Errorf("invalid domain length: %d", domainLen)
		}
		// 检查剩余空间，如果不足则扩容
		requiredSize := offset + 1 + domainLen + 2 // +2 是为了预留给后面的 Port
		if requiredSize > len(resp) {
			newResp := make([]byte, requiredSize)
			copy(newResp, resp)
			resp = newResp
		}
		_, err = io.ReadFull(conn, resp[offset+1:offset+1+domainLen])
		if err != nil {
			return nil, fmt.Errorf("read BND.ADDR (domain) error: %w", err)
		}
		bndIP = net.ParseIP(string(resp[offset+1 : offset+1+domainLen])) // 按 IP 解析，失败则视为域名
		// if bndIP == nil {
		// 	log.Printf("Warning: SOCKS5 server returned domain for BND.ADDR: %s. Proceeding with best effort.", string(resp[offset+1:offset+1+domainLen]))
		// }
		offset += 1 + domainLen

	case ATYP_IPV6:
		_, err := io.ReadFull(conn, resp[offset:offset+16])
		if err != nil {
			return nil, fmt.Errorf("read BND.ADDR (IPv6) error: %w", err)
		}
		bndIP = resp[offset : offset+16]
		offset += 16
	default:
		return nil, fmt.Errorf("unsupported BND.ADDR type in SOCKS5 response: %d", atyp)
	}

	_, err = io.ReadFull(conn, resp[offset:offset+2])
	if err != nil {
		return nil, fmt.Errorf("read BND.PORT error: %w", err)
	}
	bndPort = int(resp[offset])<<8 | int(resp[offset+1])

	return &net.TCPAddr{IP: bndIP, Port: bndPort}, nil
}

// DialTimeout 统一处理 TCP CONNECT 与 UDP ASSOCIATE 两种拨号：
// 与代理服务器的连接按需先行安全协商（UDP 形态同时取得密钥材料，
// 供后续 UDP 包加密复用）。
func (c *Socks5Client) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address format: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port: %w", err)
	}

	serverAddress := net.JoinHostPort(c.Config.ServerHost, c.Config.ServerPort)
	var ntconfig *secure.NegotiationConfig
	var keyingMaterial [32]byte
	if IsSecureNegotiationNeeded(c.Config) {
		// 和服务器这个tcp连接是需要安全协商的
		ntconfig, err = BuildNTConfigFromPCConfig(c.Config)
		if err != nil {
			return nil, fmt.Errorf("build negotiation config for SOCKS5 server %s failed: %w", serverAddress, err)
		}
		if strings.HasPrefix(network, "udp") {
			// 那么 UDP 连接需要密钥材料交换
			// 以便后续的 UDP 数据包可以使用相同的密钥材料进行加密。
			ntconfig.ErrorOnFailKeyingMaterial = true
		}
	}

	socks5Conn, err := c.Config.dialToServer(timeout)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 server %s error: %w", serverAddress, err)
	}
	if ntconfig != nil {
		nconn, err := secure.DoNegotiationContext(context.Background(), ntconfig, socks5Conn, nil)
		if err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("DoNegotiation to SOCKS5 proxy server %s failed: %w", serverAddress, err)
		}
		socks5Conn = nconn
		keyingMaterial = nconn.KeyingMaterial
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
		socks5Conn.SetDeadline(time.Now().Add(timeout))
		if err := c.socks5Handshake(socks5Conn); err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("SOCKS5 handshake(%s) failed: %w", serverAddress, err)
		}
		if _, err := sendSocks5RequestHeader(socks5Conn, CMD_CONNECT, host, port); err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("send SOCKS5 CONNECT request(%s) error: %w", serverAddress, err)
		}
		if _, err := readSocks5Response(socks5Conn); err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("read SOCKS5 CONNECT response(%s) error: %w", serverAddress, err)
		}
		socks5Conn.SetDeadline(time.Time{})
		//c.Config.Logger.Printf("Successfully connected to %s via SOCKS5 TCP proxy %s.", address, serverAddress)
		return socks5Conn, nil

	case "udp", "udp4", "udp6":
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid address format: %w", err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, fmt.Errorf("invalid port: %w", err)
		}

		// 1. TCP 控制连接
		serverTCPConn := socks5Conn
		// 设置超时时间
		serverTCPConn.SetDeadline(time.Now().Add(timeout))
		if err := c.socks5Handshake(serverTCPConn); err != nil {
			serverTCPConn.Close()
			return nil, fmt.Errorf("SOCKS5 handshake(%s) for UDP ASSOCIATE failed: %w", serverAddress, err)
		}

		// 2. 发送 UDP ASSOCIATE 请求 (DST.ADDR 和 DST.PORT 通常是 0.0.0.0:0, 但也可以指定)
		// 这里，我们将应用程序指定的 host/port 作为请求参数。
		_, err = sendSocks5RequestHeader(serverTCPConn, CMD_UDP_ASSOCIATE, host, port)
		if err != nil {
			serverTCPConn.Close()
			return nil, fmt.Errorf("send SOCKS5 UDP ASSOCIATE request(%s) error: %w", serverAddress, err)
		}

		// 3. 读取 UDP ASSOCIATE 响应，获取 SOCKS5 服务器返回的 UDP 绑定地址和端口
		var actualSocks5ServerUDPAddr net.IP // 用于存储实际服务器UDP地址
		var actualSocks5ServerUDPPort int    // 用于存储实际服务器UDP端口

		bindAddr, err := readSocks5Response(serverTCPConn)
		if err != nil {
			serverTCPConn.Close()
			return nil, fmt.Errorf("read SOCKS5 UDP ASSOCIATE response(%s) error: %w", serverAddress, err)
		}

		// 判断如果服务端给的地址是全0, 以及是否给了内网地址，客户端则用serverTCPConn.RemoteAddr()的地址
		if bindAddr.IP.IsUnspecified() || bindAddr.IP.IsPrivate() { // 检查是否是 0.0.0.0 或 ::
			// 获取 TCP 连接的对端地址，即 SOCKS5 服务器的 IP
			if tcpRemoteAddr, ok := serverTCPConn.RemoteAddr().(*net.TCPAddr); ok {
				actualSocks5ServerUDPAddr = tcpRemoteAddr.IP
				actualSocks5ServerUDPPort = bindAddr.Port // 端口用响应中的端口
			} else {
				// 理论上不会发生，但以防万一
				actualSocks5ServerUDPAddr = bindAddr.IP
				actualSocks5ServerUDPPort = bindAddr.Port
			}
		} else {
			// 服务器返回了具体的 IP 地址，直接使用
			actualSocks5ServerUDPAddr = bindAddr.IP
			actualSocks5ServerUDPPort = bindAddr.Port
		}

		// 4. 客户端本地 dialUDP 到 SOCKS5 服务器的 UDP 绑定地址
		var localUDPConn net.Conn
		localUDPConn, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: actualSocks5ServerUDPAddr, Port: actualSocks5ServerUDPPort})
		if err != nil {
			serverTCPConn.Close()
			return nil, fmt.Errorf("dial local UDP to SOCKS5 server UDP address error: %w", err)
		}

		if keyingMaterial == [32]byte{} {
		} else {
			localUDPConn, _ = secure.NewSecurePacketConn(localUDPConn, keyingMaterial)
		}

		s5uPacketConn := &Socks5UDPPacketConn{
			client:        c,
			serverTCPConn: serverTCPConn,
			localUDPConn:  localUDPConn, // 这里的 localUDPConn 已经 Dial 到 SOCKS5 服务器的 UDP 地址了
			readBuf:       make([]byte, 65535),
			writeBuf:      make([]byte, 65535),
		}
		wrapper, err := netx.NewConnFromPacketConn(s5uPacketConn, true, address)
		if err != nil {
			serverTCPConn.Close()
			return nil, fmt.Errorf("NewConnFromPacketConn(Socks5UDPPacketConn): %w", err)
		}

		serverTCPConn.SetDeadline(time.Time{})

		// 启动 goroutine 监听 TCP 控制连接的关闭，以便关闭 UDP 关联
		go func() {
			defer func() {
				if r := recover(); r != nil {
				}
			}()
			// io.Copy 阻塞直到 TCP 连接关闭或出错
			_, err := io.Copy(io.Discard, serverTCPConn)
			if err != nil && err != io.EOF {
			}
			wrapper.Close() // 当 TCP 控制连接关闭时，关闭整个 UDP 客户端关联
		}()

		//config.Logger.Printf("Successfully established SOCKS5 UDP proxy for %s. Using local UDP socket: %s", address, wrapper.LocalAddr())
		return wrapper, nil

	default:
		return nil, fmt.Errorf("unsupported network type: %s", network)
	}
}

// Listen 经代理的 BIND 能力建立远程监听（net.Listener 形态）。
func (c *Socks5Client) Listen(network, address string) (net.Listener, error) {
	bc, err := c.RemoteListen(network, address, 30*time.Second)
	if err != nil {
		return nil, err
	}

	return &socks5listener{
		boundConn:     bc,
		fakeLocalAddr: bc.LocalAddr().(*net.TCPAddr),
	}, nil
}

// RemoteListen 经 SOCKS5 BIND 在代理侧建立监听。
// timeout 是与 SOCKS5 服务器建立 BIND 过程的超时时间，不是 Listen 的等待超时。
func (c *Socks5Client) RemoteListen(network, address string, timeout time.Duration) (*Socks5BindConn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address format: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port: %w", err)
	}

	serverAddress := net.JoinHostPort(c.Config.ServerHost, c.Config.ServerPort)
	var ntconfig *secure.NegotiationConfig
	if IsSecureNegotiationNeeded(c.Config) {
		ntconfig, err = BuildNTConfigFromPCConfig(c.Config)
		if err != nil {
			return nil, fmt.Errorf("build negotiation config for SOCKS5 server %s failed: %w", serverAddress, err)
		}
	}

	socks5Conn, err := c.Config.dialToServer(timeout)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 server %s error: %w", serverAddress, err)
	}
	if ntconfig != nil {
		nconn, err := secure.DoNegotiationContext(context.Background(), ntconfig, socks5Conn, nil)
		if err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("DoNegotiation to SOCKS5 proxy server failed: %w", err)
		}
		socks5Conn = nconn
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
		socks5Conn.SetDeadline(time.Now().Add(timeout))
		if err := c.socks5Handshake(socks5Conn); err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("SOCKS5 handshake failed: %w", err)
		}
		if _, err := sendSocks5RequestHeader(socks5Conn, CMD_BIND, host, port); err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("send SOCKS5 BIND request error: %w", err)
		}
		remoteBindAddr, err := readSocks5Response(socks5Conn)
		if err != nil {
			socks5Conn.Close()
			return nil, fmt.Errorf("read SOCKS5 BIND response error: %w", err)
		}
		socks5Conn.SetDeadline(time.Time{})
		return &Socks5BindConn{
			Conn:          socks5Conn,
			fakeLocalAddr: remoteBindAddr,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported network type: %s", network)
	}
}

// Socks5BindConn 是 BIND 形态的连接：Local/Remote 地址以 BIND 响应
// 宣告的地址呈现，Accept 读取第二次 BIND 响应完成来访接纳。
type Socks5BindConn struct {
	net.Conn                    // 原始连接（嵌入）
	fakeLocalAddr  *net.TCPAddr // BIND 返回的地址
	fakeRemoteAddr *net.TCPAddr // BIND 返回的地址
}

func (b *Socks5BindConn) LocalAddr() net.Addr {
	return b.fakeLocalAddr
}

func (b *Socks5BindConn) RemoteAddr() net.Addr {
	return b.fakeRemoteAddr
}

// Accept 读取第二次 BIND 响应（来访者地址）完成接纳。
func (c *Socks5BindConn) Accept() error {
	remoteAcceptAddr, err := readSocks5Response(c)
	if err != nil {
		return fmt.Errorf("read SOCKS5 Accept response error: %w", err)
	}
	c.fakeRemoteAddr = remoteAcceptAddr
	return nil
}

// socks5listener 把单连接的 BIND 结果适配为 net.Listener（一次 Accept）。
type socks5listener struct {
	boundConn     *Socks5BindConn
	fakeLocalAddr *net.TCPAddr
}

// Accept 等待并返回下一个来访连接（BIND 单连接形态，仅一次）。
func (l *socks5listener) Accept() (net.Conn, error) {
	if l.boundConn == nil {
		return nil, fmt.Errorf("no bounded connection available")
	}
	err := l.boundConn.Accept()
	if err != nil {
		l.Close()
		return nil, err
	}

	conn := l.boundConn
	l.boundConn = nil

	return conn, nil
}

// Close 关闭监听器。
func (l *socks5listener) Close() error {
	if l.boundConn != nil {
		l.boundConn.Close()
		l.boundConn = nil
	}
	return nil
}

// Addr 返回监听地址（BIND 宣告的地址）。
func (l *socks5listener) Addr() net.Addr {
	return l.fakeLocalAddr
}

// parseHostPortToSocksAddr 辅助函数，将主机和端口转换为 SOCKS 地址字节和 ATYP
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

// socks5ReplyCodeToString 将 SOCKS5 响应码转换为可读字符串
func socks5ReplyCodeToString(code byte) string {
	switch code {
	case REP_SUCCEEDED:
		return "Succeeded"
	case REP_GENERAL_SOCKS_SERVER_FAIL:
		return "General SOCKS server failure"
	case REP_CONNECTION_NOT_ALLOWED:
		return "Connection not allowed by ruleset"
	case REP_NETWORK_UNREACHABLE:
		return "Network unreachable"
	case REP_HOST_UNREACHABLE:
		return "Host unreachable"
	case REP_CONNECTION_REFUSED:
		return "Connection refused"
	case REP_TTL_EXPIRED:
		return "TTL expired"
	case REP_COMMAND_NOT_SUPPORTED:
		return "Command not supported"
	case REP_ADDRESS_TYPE_NOT_SUPPORTED:
		return "Address type not supported"
	default:
		return fmt.Sprintf("Unknown error (%d)", code)
	}
}

// Socks5UDPPacketConn 包装器，实现 net.PacketConn 接口
type Socks5UDPPacketConn struct {
	// 客户端底层的 SOCKS5 客户端实例
	client *Socks5Client
	// 与 SOCKS5 服务器的 TCP 控制连接
	serverTCPConn net.Conn
	// 客户端本地 UDP 连接，它是一个已 Dial 到 SOCKS5 服务器 UDP 端口的 net.Conn
	// 它的底层类型是 *net.UDPConn
	localUDPConn net.Conn

	// 预分配缓冲区，避免每次 ReadFrom/WriteTo 分配
	readBuf  []byte // ReadFrom 接收用
	writeBuf []byte // WriteTo 组装用

	// 标记是否已关闭
	closed sync.Once
}

// GetUDPAssociateAddr 返回 UDP ASSOCIATE 建立的服务器侧 UDP 地址。
func (pc *Socks5UDPPacketConn) GetUDPAssociateAddr() net.Addr {
	return pc.localUDPConn.RemoteAddr()
}

// ReadFrom 从 SOCKS5 代理读取一个UDP包，实现 net.PacketConn 接口。
// 它调用 localUDPConn.Read() 获取SOCKS5响应，然后解析出真正的源地址。
func (pc *Socks5UDPPacketConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	if pc.localUDPConn == nil {
		return 0, nil, net.ErrClosed
	}
	// 1. 从已连接的 localUDPConn 读取完整的 SOCKS5 UDP 响应报文。
	//    复用预分配缓冲区，避免每次调用分配 64KB。
	respBuf := pc.readBuf
	nResp, err := pc.localUDPConn.Read(respBuf)
	if err != nil {
		return 0, nil, err
	}

	// 2. 解析 SOCKS5 UDP 响应报头以找出真正的源地址
	if nResp < 10 { // IPv4 的最小报头长度
		return 0, nil, fmt.Errorf("malformed SOCKS5 UDP response (too short): %d bytes", nResp)
	}

	resp_frag := respBuf[2]
	if resp_frag != 0x00 {
		pc.client.Config.Logger.Printf("Warning: SOCKS5 UDP response fragmented. Fragmentation is not supported.")
	}

	resp_atyp := respBuf[3]
	headerOffset := 4
	var sourceAddr net.Addr
	var sourcePort int

	switch resp_atyp {
	case ATYP_IPV4:
		if nResp < headerOffset+4+2 {
			return 0, nil, fmt.Errorf("malformed IPv4 SOCKS5 UDP response")
		}
		ip := make(net.IP, 4)
		copy(ip, respBuf[headerOffset:headerOffset+4])
		headerOffset += 4
		sourcePort = int(respBuf[headerOffset])<<8 | int(respBuf[headerOffset+1])
		sourceAddr = &net.UDPAddr{IP: ip, Port: sourcePort}
		headerOffset += 2

	case ATYP_IPV6:
		if nResp < headerOffset+16+2 {
			return 0, nil, fmt.Errorf("malformed IPv6 SOCKS5 UDP response")
		}
		ip := make(net.IP, 16)
		copy(ip, respBuf[headerOffset:headerOffset+16])
		headerOffset += 16
		sourcePort = int(respBuf[headerOffset])<<8 | int(respBuf[headerOffset+1])
		sourceAddr = &net.UDPAddr{IP: ip, Port: sourcePort}
		headerOffset += 2

	case ATYP_DOMAINNAME:
		if nResp < headerOffset+1 {
			return 0, nil, fmt.Errorf("malformed domain SOCKS5 UDP response (no length)")
		}
		domainLen := int(respBuf[headerOffset])
		headerOffset += 1
		if nResp < headerOffset+domainLen+2 {
			return 0, nil, fmt.Errorf("malformed domain SOCKS5 UDP response (short data)")
		}
		domain := string(respBuf[headerOffset : headerOffset+domainLen])
		headerOffset += domainLen
		sourcePort = int(respBuf[headerOffset])<<8 | int(respBuf[headerOffset+1])
		headerOffset += 2
		sourceAddr = &netx.NameUDPAddr{
			Net:     "name",
			Address: fmt.Sprintf("%s:%d", domain, sourcePort),
		}

	default:
		return 0, nil, fmt.Errorf("unsupported ATYP in SOCKS5 UDP response: %d", resp_atyp)
	}

	// 复制数据部分
	dataOffset := headerOffset
	dataLen := nResp - dataOffset
	if dataLen < 0 {
		return 0, nil, fmt.Errorf("invalid SOCKS5 UDP response data length")
	}
	if dataLen > len(b) {
		n = copy(b, respBuf[dataOffset:dataOffset+len(b)])
		//log.Printf("Warning: UDP response truncated. Packet size: %d, Buffer size: %d", dataLen, len(b))
	} else {
		n = copy(b, respBuf[dataOffset:nResp])
	}

	return n, sourceAddr, nil
}

// WriteTo 将一个UDP包通过SOCKS5代理发送到指定的目标地址addr，实现 net.PacketConn 接口。
// 它将用户数据封装在SOCKS5头部中，然后调用 localUDPConn.Write() 发送到SOCKS5服务器。
func (pc *Socks5UDPPacketConn) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	if pc.localUDPConn == nil {
		return 0, net.ErrClosed
	}

	var (
		host    string
		port    int
		portStr string
	)

	switch a := addr.(type) {
	case *net.UDPAddr:
		host = a.IP.String()
		port = a.Port
	case *netx.NameUDPAddr: // 自己的类型
		host, portStr, err = net.SplitHostPort(a.Address)
		if err != nil {
			return 0, fmt.Errorf("invalid UDP target address: %w", err)
		}
		port, _ = strconv.Atoi(portStr)
	default:
		// fallback: try resolve (可能丢失域名)
		udpAddr, err := net.ResolveUDPAddr(addr.Network(), addr.String())
		if err != nil {
			return 0, fmt.Errorf("invalid or non-UDP target address: %w", err)
		}
		host = udpAddr.IP.String()
		port = udpAddr.Port
	}

	addrBytes, atyp, err := parseHostPortToSocksAddr(host)
	if err != nil {
		return 0, fmt.Errorf("failed to parse target host for SOCKS5 header: %w", err)
	}

	// 在预分配缓冲区中原地构建 SOCKS5 UDP 请求报文
	buf := pc.writeBuf
	buf[0] = SOCKS5_UDP_RSV >> 8
	buf[1] = SOCKS5_UDP_RSV & 0xFF // RSV
	buf[2] = 0x00                  // FRAG
	buf[3] = atyp                  // ATYP
	off := 4
	off += copy(buf[off:], addrBytes)
	buf[off] = byte(port >> 8)
	buf[off+1] = byte(port & 0xFF)
	off += 2
	off += copy(buf[off:], b)

	_, err = pc.localUDPConn.Write(buf[:off])
	if err != nil {
		return 0, err
	}

	// 返回写入的原始用户数据长度
	return len(b), nil
}

// Close 关闭连接
func (pc *Socks5UDPPacketConn) Close() error {
	var err error
	pc.closed.Do(func() {
		if pc.serverTCPConn != nil {
			err = pc.serverTCPConn.Close()
		}
		//remoteaddr := ""
		if pc.localUDPConn != nil {
			//remoteaddr = pc.localUDPConn.LocalAddr().String()
			// 如果 serverTCPConn.Close() 出错，这里的错误可能会覆盖它。
			// 在实际应用中可能需要更复杂的错误处理。
			closeErr := pc.localUDPConn.Close()
			if err == nil {
				err = closeErr
			}
		}
		//log.Println("Socks5UDPPacketConn closed(", remoteaddr, ").")
	})
	return err
}

// LocalAddr 返回本地地址
func (pc *Socks5UDPPacketConn) LocalAddr() net.Addr {
	if pc.localUDPConn != nil {
		return pc.localUDPConn.LocalAddr()
	}
	return nil
}

// SetDeadline, SetReadDeadline, SetWriteDeadline 直接代理到下层连接
func (pc *Socks5UDPPacketConn) SetDeadline(t time.Time) error {
	if pc.localUDPConn != nil {
		return pc.localUDPConn.SetDeadline(t)
	}
	return net.ErrClosed
}

func (pc *Socks5UDPPacketConn) SetReadDeadline(t time.Time) error {
	if pc.localUDPConn != nil {
		return pc.localUDPConn.SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (pc *Socks5UDPPacketConn) SetWriteDeadline(t time.Time) error {
	if pc.localUDPConn != nil {
		return pc.localUDPConn.SetWriteDeadline(t)
	}
	return net.ErrClosed
}
