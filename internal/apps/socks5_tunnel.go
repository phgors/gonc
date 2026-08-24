package apps

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/acl"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
)


// SOCKS5 隧道数据面：本地入口（ServeProxyOnTunnel，SOCKS5/HTTP 双协议）
// 与链路隧道对端出口（handleSocks5ClientOnStream/handleRemote*）；流协议
// tcp://host:port 与 udp:// 见 docs/architecture.md。

// handleTCPConnectViaTunnel 处理 TCP CONNECT 命令并通过隧道转发
func handleTCPConnectViaTunnel(config *Socks5uConfig, clientConn net.Conn, tunnelStream net.Conn, targetHost string, targetPort int, proxyHeader []byte) error {
	// 发送代理请求给远端: "tcp://target_host:target_port\n"
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	requestLine := fmt.Sprintf("%s%s\n", TUNNEL_REQ_TCP, targetAddr)
	_, err := tunnelStream.Write([]byte(requestLine))
	if err != nil {
		sendSocks5Response(clientConn, REP_GENERAL_SOCKS_SERVER_FAIL, "0.0.0.0", 0)
		return fmt.Errorf("write tunnel request error: %w", err)
	}
	config.Logger.Printf("TCP: %s->%s connecting...", clientConn.RemoteAddr().String(), targetAddr)

	tunnelStream.SetReadDeadline(time.Now().Add(25 * time.Second))
	// 读取远端连接结果（例如 "OK\n" 或 "ERROR: reason\n"）
	responseLine, err := netx.ReadString(tunnelStream, '\n', 1024)
	if err != nil {
		config.Logger.Printf("%s->%s error: %v", clientConn.RemoteAddr().String(), targetAddr, err)
		sendSocks5Response(clientConn, REP_GENERAL_SOCKS_SERVER_FAIL, "0.0.0.0", 0)
		return fmt.Errorf("read tunnel response error: %w", err)
	}
	responseLine = strings.TrimSpace(responseLine)

	if !strings.HasPrefix(responseLine, "OK") {
		config.Logger.Printf("%s->%s failed: %s", clientConn.RemoteAddr().String(), targetAddr, responseLine)
		sendSocks5Response(clientConn, REP_GENERAL_SOCKS_SERVER_FAIL, "0.0.0.0", 0) // 根据远端错误细化SOCKS5错误码
		return fmt.Errorf("tunnel TCP connect failed: %s", responseLine)
	}

	// pp=v2：在客户端真实数据之前，向 stream 注入 PROXY v2 头部，由对端透传到目标业务
	if len(proxyHeader) > 0 {
		if _, err := tunnelStream.Write(proxyHeader); err != nil {
			return fmt.Errorf("write PROXY v2 header to tunnel: %w", err)
		}
	}

	// 成功响应SOCKS5客户端
	// 这里我们没有远端绑定的实际地址和端口，所以使用 0.0.0.0:0 或者客户端连接的源IP/端口
	// 根据SOCKS5协议，BND.ADDR和BND.PORT应该是服务器用于连接目标的地址/端口
	// 但在这里，连接目标在远端，所以我们通常返回代理服务器本身的地址（即 0.0.0.0:0 或本地监听地址）
	// 或者为了更严谨，可以要求远端在OK后回传其绑定的地址和端口。
	// 这里简化，返回 0.0.0.0:0
	sendSocks5Response(clientConn, REP_SUCCEEDED, "0.0.0.0", 0)
	tunnelStream.SetReadDeadline(time.Time{})

	bidirectionalCopy(clientConn, tunnelStream)
	return nil
}

// handleHTTPConnectViaTunnel 处理隧道形态的 HTTP CONNECT：向远端发
// "tcp://host:port" 请求，OK 后注入 PROXY 头、回客户端 200 并双向桥接。
func handleHTTPConnectViaTunnel(config *Socks5uConfig, clientConn net.Conn, tunnelStream net.Conn, targetHost string, targetPort int, proxyHeader []byte) error {
	// 发送代理请求给远端: "tcp://target_host:target_port\n"
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	requestLine := fmt.Sprintf("%s%s\n", TUNNEL_REQ_TCP, targetAddr)
	_, err := tunnelStream.Write([]byte(requestLine))
	if err != nil {
		// 发送失败，告诉 HTTP 客户端网关错误
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("write tunnel request error: %w", err)
	}
	config.Logger.Printf("HTTP-CONNECT: %s->%s connecting...", clientConn.RemoteAddr().String(), targetAddr)

	tunnelStream.SetReadDeadline(time.Now().Add(25 * time.Second))
	// 读取远端连接结果（例如 "OK\n" 或 "ERROR: reason\n"）
	responseLine, err := netx.ReadString(tunnelStream, '\n', 1024)
	if err != nil {
		config.Logger.Printf("%s->%s tunnel read error: %v", clientConn.RemoteAddr().String(), targetAddr, err)
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("read tunnel response error: %w", err)
	}
	responseLine = strings.TrimSpace(responseLine)

	if !strings.HasPrefix(responseLine, "OK") {
		config.Logger.Printf("%s->%s failed: %s", clientConn.RemoteAddr().String(), targetAddr, responseLine)
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("tunnel handshake failed: %s", responseLine)
	}

	// pp=v2：注入 PROXY v2 头给对端透传
	if len(proxyHeader) > 0 {
		if _, err := tunnelStream.Write(proxyHeader); err != nil {
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return fmt.Errorf("write PROXY v2 header to tunnel: %w", err)
		}
	}

	// 4. 告诉 HTTP 客户端连接已建立 (关键步骤)
	// 浏览器收到这个 200 后，就会开始发送 TLS 握手包或原始 TCP 数据
	_, err = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		return fmt.Errorf("send 200 OK failed: %w", err)
	}
	tunnelStream.SetReadDeadline(time.Time{})

	bidirectionalCopy(clientConn, tunnelStream)
	return nil
}

// handleHTTPRequestViaTunnel 处理隧道形态的普通 HTTP 请求（非 CONNECT）：
// 经隧道建立到目标的 TCP、原样转发请求与响应（强制短连接）。
func handleHTTPRequestViaTunnel(config *Socks5uConfig, clientConn net.Conn, req *http.Request, tunnelConn net.Conn, targetHost string, targetPort int, proxyHeader []byte) error {

	bufTunnelStream := netx.NewBufferedConn(tunnelConn)

	// 发送代理请求给远端: "tcp://target_host:target_port\n"
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	requestLine := fmt.Sprintf("%s%s\n", TUNNEL_REQ_TCP, targetAddr)
	_, err := bufTunnelStream.Write([]byte(requestLine))
	if err != nil {
		// 发送失败，告诉 HTTP 客户端网关错误
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("write tunnel request error: %w", err)
	}
	config.Logger.Printf("HTTP-REQ: %s->%s connecting...", clientConn.RemoteAddr().String(), targetAddr)

	bufTunnelStream.SetReadDeadline(time.Now().Add(25 * time.Second))
	// 读取远端连接结果（例如 "OK\n" 或 "ERROR: reason\n"）
	responseLine, err := bufTunnelStream.Reader.ReadString('\n')
	if err != nil {
		config.Logger.Printf("%s->%s tunnel read error: %v", clientConn.RemoteAddr().String(), targetAddr, err)
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("read tunnel response error: %w", err)
	}
	responseLine = strings.TrimSpace(responseLine)

	if !strings.HasPrefix(responseLine, "OK") {
		config.Logger.Printf("%s->%s failed: %s", clientConn.RemoteAddr().String(), targetAddr, responseLine)
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("tunnel handshake failed: %s", responseLine)
	}

	// pp=v2：在 HTTP 请求字节之前注入 PROXY v2 头给对端透传
	if len(proxyHeader) > 0 {
		if _, err := bufTunnelStream.Write(proxyHeader); err != nil {
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return fmt.Errorf("write PROXY v2 header to tunnel: %w", err)
		}
	}

	req.Close = true
	req.Header.Set("Connection", "close")
	req.Header.Set("Proxy-Connection", "close")

	// 7. 删除逐跳头部
	delHopHeaders(req.Header)

	// req.Write 会处理 Method, URL, Headers 和 Body 的写入
	if err := req.Write(bufTunnelStream); err != nil {
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("write request to tunnel failed: %w", err)
	}

	resp, err := http.ReadResponse(bufTunnelStream.Reader, req)
	if err != nil {
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return fmt.Errorf("read response from tunnel failed: %w", err)
	}
	defer resp.Body.Close()

	// 9. 响应回写给客户端
	delHopHeaders(resp.Header)

	// 强制告诉客户端关闭连接
	resp.Header.Set("Connection", "close")
	resp.Close = true

	bufTunnelStream.SetReadDeadline(time.Time{})

	err = resp.Write(clientConn)
	if err != nil {
		return fmt.Errorf("write response failed: %w", err)
	}

	return nil
}

// handleUDPAssociateViaTunnel 处理 UDP ASSOCIATE 命令并通过隧道转发
func handleUDPAssociateViaTunnel(config *Socks5uConfig, clientConn net.Conn, keyingMaterial [32]byte, tunnelStream net.Conn, targetHost string, targetPort int) error {
	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	// 1. 本地 SOCKS5 服务器为客户端创建一个 UDP 监听端口
	//    客户端会将 UDP 数据包发送到这个本地端口
	cliIP, _, _ := net.SplitHostPort(clientConn.LocalAddr().String())
	localUDPAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cliIP, "0"))
	if err != nil {
		sendSocks5Response(clientConn, REP_GENERAL_SOCKS_SERVER_FAIL, "0.0.0.0", 0)
		return fmt.Errorf("resolve local UDP addr error: %w", err)
	}

	localUDPConn, err := net.ListenUDP("udp", localUDPAddr)
	if err != nil {
		sendSocks5Response(clientConn, REP_GENERAL_SOCKS_SERVER_FAIL, "0.0.0.0", 0)
		return fmt.Errorf("listen local UDP error: %w", err)
	}
	defer localUDPConn.Close() // 确保本地 UDP 监听器关闭

	config.Logger.Printf("UDP-Associate-C: Using UDP socket: %s", localUDPConn.LocalAddr())

	//不指定具体serverIP时将告诉客户端0.0.0.0，因为服务器看不到自己真正的公网IP，localUDPConn.LocalAddr()可能会服务器的内网IP
	bindIP := config.ServerIP
	bindPort := localUDPConn.LocalAddr().(*net.UDPAddr).Port

	// 2. 回复 SOCKS5 客户端成功响应，告知其本地 UDP 转发的地址和端口
	err = sendSocks5Response(clientConn, REP_SUCCEEDED, bindIP, bindPort)
	if err != nil {
		return fmt.Errorf("send UDP associate response error: %w", err)
	}

	// 4. 发送 UDP 代理请求给远端: "udp://target_host:target_port\n"
	// 实际上，对于 UDP ASSOCIATE，客户端的 initial targetHost/Port 通常是 0.0.0.0:0
	// 真正的目标地址会在每个 UDP 包中携带。
	// 这里我们发送一个通用的 UDP 关联请求，告诉远端准备好接收 SOCKS5 UDP 数据报。
	requestLine := fmt.Sprintf("%s%s\n", TUNNEL_REQ_UDP, targetAddr) // 尽管targetHost/Port可能是0.0.0.0:0, 还是发过去
	_, err = tunnelStream.Write([]byte(requestLine))
	if err != nil {
		return fmt.Errorf("write tunnel request error: %w", err)
	}

	// 读取远端连接结果（例如 "OK\n" 或 "ERROR: reason\n"）
	responseLine, err := netx.ReadString(tunnelStream, '\n', 1024)
	if err != nil {
		return fmt.Errorf("read tunnel response error: %w", err)
	}
	responseLine = strings.TrimSpace(responseLine)

	if !strings.HasPrefix(responseLine, "OK") {
		config.Logger.Printf("Tunnel UDP associate failed: %s", responseLine)
		return fmt.Errorf("tunnel UDP associate failed: %s", responseLine)
	}

	// 用于同步客户端 TCP 连接关闭和本地 UDP 监听器关闭
	var wg sync.WaitGroup
	wg.Add(1)

	// 5. 启动一个 goroutine，等待客户端 TCP 连接关闭，然后关闭本地 UDP 监听和隧道流
	go func() {
		defer wg.Done()
		io.Copy(io.Discard, clientConn) // 仅读取直到EOF或错误
		localUDPConn.Close()            // 这会中断 UDP 转发循环
		tunnelStream.Close()            // 关闭隧道流
	}()

	// 6. 启动 UDP 数据转发：客户端本地 UDP <-> 隧道流
	// 这部分是关键：本地 SOCKS5 服务器接收客户端的 SOCKS5 UDP 包，然后通过隧道流转发到远端
	// 同时，接收远端通过隧道流返回的 SOCKS5 UDP 包，再转发给客户端。

	clientAddr := clientConn.RemoteAddr()
	if clientAddr == nil {
		return fmt.Errorf("get clientConn RemoteAddr error")
	}

	var clientIP net.IP
	switch a := clientAddr.(type) {
	case *net.TCPAddr:
		clientIP = a.IP
	case *net.UDPAddr:
		clientIP = a.IP
	default:
		return fmt.Errorf("unknown clientConn RemoteAddr type: %s", clientAddr.Network())
	}

	if keyingMaterial == [32]byte{} {
		handleLocalUDPToTunnel(config, localUDPConn, tunnelStream, clientIP)
	} else {
		localUDPConnSS, _ := secure.NewSecureUDPConn(localUDPConn, keyingMaterial)
		handleLocalUDPToTunnel(config, localUDPConnSS, tunnelStream, clientIP)
	}

	clientConn.Close()
	wg.Wait() // 等待 TCP 关闭 goroutine 结束
	return nil
}

// handleLocalUDPToTunnel 是运行在本地客户端
// 负责将本地 SOCKS5 客户端的 UDP 数据包封装并通过 tunnelStream 发送给远端
// 并接收远端封装的 UDP 响应，解封装后发回给客户端。
func handleLocalUDPToTunnel(config *Socks5uConfig, localUDPConn net.PacketConn, tunnelStream net.Conn, clientIP net.IP) {
	var clientActualUDPAddr *net.UDPAddr // 记录 SOCKS5 客户端的实际 UDP 源地址
	var once sync.Once                   // 确保只捕获一次客户端 UDP 地址

	ctxRoot, cancelRoot := context.WithCancel(context.Background())
	defer cancelRoot()
	// 用于等待两个 goroutine 结束
	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: 从 localUDPConn 接收 SOCKS5 UDP 包，封装后发送到 tunnelStream
	go func(cancel context.CancelFunc) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				config.Logger.Printf("Recovered from panic in localUDPConn to tunnelStream: %v", r)
			}
			cancel()
		}()

		// 预分配帧缓冲区: [2字节长度前缀][SOCKS5 UDP 数据]
		frameBuf := make([]byte, 2+65535)

		for {
			select {
			case <-ctxRoot.Done():
				return
			default:
			}
			// 设置读取超时，以便在 localUDPConn 关闭时能退出循环
			localUDPConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, cliAddr, err := localUDPConn.ReadFrom(frameBuf[2:]) // 直接读入偏移2处，预留长度前缀
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // 超时，继续等待
				}
				config.Logger.Printf("Error reading from local UDP for client %s: %v", clientIP, err)
				return // 非临时错误或连接关闭，退出 goroutine
			}
			cliUDPAddr := cliAddr.(*net.UDPAddr) // 确保类型转换正确

			// 确保只处理来自 SOCKS5 客户端 IP 的 UDP 包，增强安全性
			if clientIP != nil && !cliUDPAddr.IP.Equal(clientIP) {
				config.Logger.Printf("Received UDP packet from unexpected source: %s, expected: %s. Dropping.", cliUDPAddr.IP, clientIP)
				continue
			}

			// 首次收到客户端的 UDP 包时，保存其源地址
			once.Do(func() {
				clientActualUDPAddr = cliUDPAddr
				config.Logger.Printf("UDP: %s associated", clientActualUDPAddr)
			})

			// 封装数据包：[Length (2 bytes)] [SOCKS5 UDP Header + Data]
			if n > 65535 {
				config.Logger.Printf("UDP packet too large (%d bytes) for 2-byte length prefix. Dropping.", n)
				continue
			}
			binary.BigEndian.PutUint16(frameBuf[0:2], uint16(n))

			// 一次 Write 发送完整帧
			_, err = tunnelStream.Write(frameBuf[:2+n])
			if err != nil {
				config.Logger.Printf("Error writing SOCKS5 UDP frame to tunnel stream: %v", err)
				return
			}
		}
	}(cancelRoot)

	// Goroutine 2: 从 tunnelStream 接收封装的数据包，解封装后发送到 localUDPConn
	go func(cancel context.CancelFunc) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				config.Logger.Printf("Recovered from panic in tunnelStream to localUDPConn: %v", r)
			}
			cancel()
		}()

		lengthBytes := make([]byte, 2)
		// 使用一个较大的缓冲区来接收完整的 UDP 包
		packetBuf := make([]byte, 65535)

		for {
			select {
			case <-ctxRoot.Done():
				return
			default:
			}
			// 设置读取超时，以便在 tunnelStream 关闭时能退出循环
			tunnelStream.SetReadDeadline(time.Now().Add(5 * time.Second))

			// 1. 读取长度前缀
			_, err := io.ReadFull(tunnelStream, lengthBytes)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // 超时，继续等待
				}
				if err == io.EOF {
					config.Logger.Println("Tunnel stream closed from remote for UDP responses. Exiting.")
					return // 流关闭
				}
				config.Logger.Printf("Error reading length prefix from tunnel stream: %v", err)
				return // 非 EOF 错误，退出
			}

			packetLength := binary.BigEndian.Uint16(lengthBytes) // 解析长度

			if packetLength == 0 {
				config.Logger.Printf("Received zero-length UDP packet from tunnel. Skipping.")
				continue
			}
			if packetLength > uint16(len(packetBuf)) {
				config.Logger.Printf("Received too large UDP packet from tunnel (%d bytes). Dropping.", packetLength)
				// 尝试跳过这个无效包，但可能导致同步问题
				// 更好的做法是直接退出，因为这表明协议错误
				return
			}

			// 2. 根据长度读取完整的 SOCKS5 UDP 数据报
			_, err = io.ReadFull(tunnelStream, packetBuf[:packetLength])
			if err != nil {
				if err == io.EOF {
					config.Logger.Println("Tunnel stream closed from remote while reading UDP packet body. Exiting.")
				}
				config.Logger.Printf("Error reading UDP packet body from tunnel stream: %v", err)
				return // 错误，退出
			}

			// 3. 将 SOCKS5 UDP 数据报发送回 SOCKS5 客户端
			if clientActualUDPAddr == nil {
				config.Logger.Printf("Warning: Client's UDP address not yet known for sending responses. Dropping packet from tunnel.")
				continue // 客户端还没发过包，不知道往哪里回传
			}

			_, err = localUDPConn.WriteTo(packetBuf[:packetLength], clientActualUDPAddr)
			if err != nil {
				config.Logger.Printf("Error writing UDP response to client %s via local UDP: %v", clientActualUDPAddr, err)
				// 这里通常不直接 return，因为可能只是单个包发送失败，不影响后续包
				// 但如果错误是连接关闭，那也会在 ReadFromUDP 时检测到并退出
			}
		}
	}(cancelRoot)

	// 等待任一 goroutine 触发 cancel，然后关闭连接强制另一个退出
	<-ctxRoot.Done()
	localUDPConn.Close()
	tunnelStream.Close()
	wg.Wait()
}

// ServeProxyOnTunnel 是隧道形态（link/linkagent）的代理服务入口。
//
// conn 是本地应用接入的客户端连接，stream 是 mux 申请下来的 channel：
// 1、先通过 conn 完成代理握手和请求（支持 SOCKS5 的 TCP/UDP 与 HTTP 代理）；
// 2、将代理请求封装为 "tcp://host:port\n" / "udp://host:port\n" 经 stream
//
//	发到远端；
//
// 3、等待 stream 反馈连接结果，再将结果反馈给 conn 并进入转发。
func ServeProxyOnTunnel(config *Socks5uConfig, conn net.Conn, keyingMaterial [32]byte, stream net.Conn, proxyHeader []byte) {
	config.Logger.Printf("New client connected from %s", conn.RemoteAddr())
	var err error
	var httpreq *http.Request
	var cmd string
	var targetHost string
	var targetPort int

	conn.SetReadDeadline(time.Now().Add(20 * time.Second))

	bufConn := netx.NewBufferedConn(conn)
	head, err := bufConn.Reader.Peek(1)
	if err != nil {
		config.Logger.Printf("Peek from %s error : %v", conn.RemoteAddr(), err)
		return
	} else if len(head) == 0 {
		return
	}

	// 判断协议并分流
	switch head[0] {
	case 0x05:
		// 1. SOCKS5 握手
		s5auth := Socks5AuthConfig{
			AuthenticateUser: nil,
		}
		if config.Username != "" || config.Password != "" {
			s5auth.AuthenticateUser = func(u, p string) bool {
				return u == config.Username && p == config.Password
			}
		}
		err = handleSocks5Handshake(bufConn, &s5auth)
		if err != nil {
			config.Logger.Printf("SOCKS5 handshake failed for %s: %v", conn.RemoteAddr(), err)
			return
		}

		// 2. SOCKS5 请求 (TCP CONNECT 或 UDP ASSOCIATE)
		req, err := handleSocks5Request(bufConn)
		if err != nil {
			config.Logger.Printf("SOCKS5 request failed for %s: %v", conn.RemoteAddr(), err)
			return
		}

		cmd = req.Command
		targetHost, targetPort = req.Host, req.Port
		conn = bufConn
	default:
		req, err := handleHTTPProxyHandShake(bufConn, config.Username, config.Password)
		if err != nil {
			config.Logger.Printf("HTTP handshake failed for %s: %v", conn.RemoteAddr(), err)
			return
		}
		if req.Method == http.MethodConnect {
			cmd = "HTTP-CONNECT"
			// 提取 Host 和 Port
			host, portStr, err := net.SplitHostPort(req.Host)
			if err != nil {
				// 如果只有域名没有端口，默认 443
				host = req.Host
				portStr = "443"
			}
			targetHost = host
			targetPort, _ = strconv.Atoi(portStr)
		} else {
			// 普通 HTTP 请求 (GET http://example.com/...)
			cmd = "HTTP-REQ"

			// 规范化 URL
			if req.URL.Scheme == "" {
				req.URL.Scheme = "http"
			}
			if req.URL.Host == "" {
				req.URL.Host = req.Host
			}

			targetHost = req.URL.Hostname()
			targetPortStr := req.URL.Port()
			if targetPortStr == "" {
				targetPortStr = "80"
			}
			targetPort, _ = strconv.Atoi(targetPortStr)
			httpreq = req
		}
		conn = bufConn
	}
	conn.SetReadDeadline(time.Time{})

	switch cmd {
	case "CONNECT":
		err = handleTCPConnectViaTunnel(config, conn, stream, targetHost, targetPort, proxyHeader)
	case "HTTP-CONNECT":
		err = handleHTTPConnectViaTunnel(config, conn, stream, targetHost, targetPort, proxyHeader)
	case "HTTP-REQ":
		err = handleHTTPRequestViaTunnel(config, conn, httpreq, stream, targetHost, targetPort, proxyHeader)
	case "UDP":
		err = handleUDPAssociateViaTunnel(config, conn, keyingMaterial, stream, targetHost, targetPort)
	default:
		config.Logger.Printf("Unsupported command: %s, from client %s ", cmd, conn.RemoteAddr())
		return
	}

	if err != nil {
		config.Logger.Printf("Proxy session %s->%s (%s) finished with error: %v",
			conn.RemoteAddr(), targetHost, cmd, err)
	} else {
		config.Logger.Printf("Proxy session %s->%s (%s) finished.",
			conn.RemoteAddr(), targetHost, cmd)
	}
}

// handleSocks5ClientOnMuxStream 处理每个通过 MuxSession 传入的 Stream
func handleSocks5ClientOnStream(config *Socks5uConfig, tunnelStream net.Conn) {
	defer tunnelStream.Close()

	// 读取流的第一个请求行
	tunnelStream.SetReadDeadline(time.Now().Add(30 * time.Second))
	requestLine, err := netx.ReadString(tunnelStream, '\n', 1024)
	tunnelStream.SetReadDeadline(time.Time{}) // 读完重置
	if err != nil {
		config.Logger.Printf("Failed to read request line from mux stream: %v", err)
		return
	}
	requestLine = strings.TrimSpace(requestLine)

	if strings.HasPrefix(requestLine, TUNNEL_REQ_TCP) {
		targetAddr := strings.TrimPrefix(requestLine, TUNNEL_REQ_TCP)
		handleRemoteTCPConnect(config, tunnelStream, targetAddr)
	} else if strings.HasPrefix(requestLine, TUNNEL_REQ_UDP) {
		handleRemoteUDPAssociate(config, tunnelStream)
	} else {
		config.Logger.Printf("Unknown request type from mux stream: %s", requestLine)
		_, writeErr := tunnelStream.Write([]byte("ERROR: Unknown request type\n"))
		if writeErr != nil {
			config.Logger.Printf("Failed to write error response: %v", writeErr)
		}
		return
	}
}

// handleRemoteTCPConnect 处理远端 TCP CONNECT 代理
func handleRemoteTCPConnect(config *Socks5uConfig, tunnelStream net.Conn, targetAddr string) {
	config.Logger.Printf("TCP-Connect: %s", targetAddr)

	var targetConn net.Conn
	var err error

	d := &net.Dialer{
		Timeout: 25 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	lresolvedAddr, rResolvedAddr, isDenied, aclErr := acl.ResolveAddrWithACL(ctx, config.AccessCtrl, "tcp", config.Localbind, targetAddr)
	if aclErr != nil {
		if isDenied {
			config.Logger.Printf("Access control denied for target %s", targetAddr)
			tunnelStream.Write([]byte("ERROR: Access denied\n"))
		} else {
			tunnelStream.Write([]byte(fmt.Sprintf("ERROR: %v\n", aclErr)))
		}
		return
	}
	d.LocalAddr = lresolvedAddr
	targetConn, err = d.Dial("tcp", rResolvedAddr.String())
	if err != nil {
		config.Logger.Printf("Failed to connect to target %s: %v", targetAddr, err)
		// 向流写入错误响应
		_, writeErr := tunnelStream.Write([]byte(fmt.Sprintf("ERROR: %v\n", err)))
		if writeErr != nil {
			config.Logger.Printf("Failed to write error response: %v", writeErr)
		}
		return
	}
	defer targetConn.Close()

	// 成功建立连接，向流写入 "OK\n"
	_, err = tunnelStream.Write([]byte("OK\n"))
	if err != nil {
		config.Logger.Printf("Failed to write OK response to mux stream: %v", err)
		return
	}

	// 若握手期已确认对端会发 PROXY v2，则在数据 copy 之前先消费这个头部、
	// 解析出 src/dst 用于日志，并把原始字节原样写入 targetConn 让目标业务感知。
	if config.ExpectProxyHeader {
		tunnelStream.SetReadDeadline(time.Now().Add(25 * time.Second))
		raw, src, dst, perr := ReadProxyV2Header(tunnelStream)
		tunnelStream.SetReadDeadline(time.Time{})
		if perr != nil {
			config.Logger.Printf("PROXY v2 header read failed for %s: %v", targetAddr, perr)
			return
		}
		if src != nil && dst != nil {
			config.Logger.Printf("TCP-Connect (pp v2): %s -> %s (origDst=%s)", src.String(), targetAddr, dst.String())
		} else {
			config.Logger.Printf("TCP-Connect (pp v2 LOCAL): %s", targetAddr)
		}
		if _, werr := targetConn.Write(raw); werr != nil {
			config.Logger.Printf("write PROXY v2 header to target %s failed: %v", targetAddr, werr)
			return
		}
	}

	// 双向数据转发：隧道流 <-> 目标连接
	bidirectionalCopy(targetConn, tunnelStream)
	config.Logger.Printf("TCP relay for %s ended.", targetAddr)
}

// handleRemoteUDPAssociate 是运行在远程的
// 它只创建一个 UDP socket (remoteLocalUDPConn)，
// 所有从 tunnelStream 接收的 SOCKS5 UDP 数据报都通过这个 socket 发送出去，
// 并且所有从这个 socket 接收的 UDP 响应包都封装后通过 tunnelStream 传回本地代理。
func handleRemoteUDPAssociate(config *Socks5uConfig, tunnelStream net.Conn) {
	// 远端创建一个通用的 UDP socket，用于向任意目标发送和接收 UDP 包
	// 绑定到 0.0.0.0:0，让操作系统选择一个可用端口
	var localAddr *net.UDPAddr
	if len(config.Localbind) > 0 {
		lAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(config.Localbind[0], "0"))
		if err != nil {
			tunnelStream.Write([]byte(fmt.Sprintf("ERROR: Failed to ResolveUDPAddr: %v\n", err)))
			return
		}
		localAddr = lAddr
	}

	remoteLocalUDPConn, err := net.ListenUDP("udp", localAddr)
	if err != nil {
		config.Logger.Printf("Failed to listen on remote local UDP: %v", err)
		// 如果这里失败，需要向隧道流写回错误信息
		_, writeErr := tunnelStream.Write([]byte(fmt.Sprintf("ERROR: Failed to open remote UDP socket: %v\n", err)))
		if writeErr != nil {
			config.Logger.Printf("Failed to write error response: %v", writeErr)
		}
		return
	}
	defer remoteLocalUDPConn.Close() // 确保远端 UDP socket 关闭

	// 向隧道流发送 "OK\n" 响应，通知本地代理 UDP 关联成功
	_, err = tunnelStream.Write([]byte("OK\n"))
	if err != nil {
		config.Logger.Printf("Failed to write OK response for UDP Associate to mux stream: %v", err)
		return
	}
	config.Logger.Printf("UDP-Associate-S: Using UDP socket: %s", remoteLocalUDPConn.LocalAddr())

	var wg sync.WaitGroup // 用于等待两个并发的 UDP 转发 goroutine 结束
	wg.Add(2)
	ctxRoot, cancelRoot := context.WithCancel(context.Background())
	defer cancelRoot()
	var once sync.Once

	// Goroutine 1: 从 tunnelStream 接收封装的 SOCKS5 UDP 数据报，解封装后发送到目标
	go func(cancel context.CancelFunc) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				config.Logger.Printf("Recovered from panic in tunnelStream to remote UDP sender: %v", r)
			}
			cancel()
		}()

		lengthBytes := make([]byte, 2)
		packetBuf := make([]byte, 65535)                 // 用于接收完整的 SOCKS5 UDP 数据报
		targetAddrCache := make(map[string]*net.UDPAddr) // 缓存目标地址解析结果

		for {
			select {
			case <-ctxRoot.Done():
				return
			default:
			}
			// 设置读取超时，以便在 tunnelStream 关闭时能退出循环
			tunnelStream.SetReadDeadline(time.Now().Add(5 * time.Second))

			// 1. 读取长度前缀
			_, err := io.ReadFull(tunnelStream, lengthBytes)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // 超时，继续等待
				}
				if isExpectedNetClose(err) {
					return
				}
				config.Logger.Printf("Error reading length prefix from tunnel stream for UDP: %v", err)
				return // 非 EOF 错误，退出此 goroutine
			}

			packetLength := int(binary.BigEndian.Uint16(lengthBytes)) // 解析长度

			if packetLength == 0 {
				config.Logger.Printf("Received zero-length UDP packet from tunnel. Skipping.")
				continue
			}
			if packetLength > len(packetBuf) {
				config.Logger.Printf("Received too large UDP packet from tunnel (%d bytes). Dropping.", packetLength)
				return // 协议错误，退出此 goroutine
			}

			// 2. 根据长度读取完整的 SOCKS5 UDP 数据报
			_, err = io.ReadFull(tunnelStream, packetBuf[:packetLength])
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // 超时，继续等待
				}
				if isExpectedNetClose(err) {
					return
				}
				config.Logger.Printf("Error reading UDP packet body from tunnel stream: %v", err)
				return // 错误，退出此 goroutine
			}

			// 3. 解析 SOCKS5 UDP 报头，获取目标地址和端口
			// (SOCKS5_UDP_RSV, SOCKS5_UDP_FRAG, ATYP, DST.ADDR, DST.PORT, DATA)
			if packetLength < 10 { // 最小 SOCKS5 UDP 报头大小
				config.Logger.Printf("Received malformed SOCKS5 UDP packet (too short): %d bytes. Dropping.", packetLength)
				continue
			}

			// rsv := packetBuf[0:2]
			frag := packetBuf[2]
			atyp := packetBuf[3]

			if frag != SOCKS5_UDP_FRAG {
				config.Logger.Printf("UDP fragmentation not supported by remote. Dropping fragmented packet.")
				continue
			}

			var targetHost string
			var targetPort int
			dataOffset := 0

			switch atyp {
			case ATYP_IPV4:
				if packetLength < 10 {
					continue
				}
				targetHost = net.IPv4(packetBuf[4], packetBuf[5], packetBuf[6], packetBuf[7]).String()
				targetPort = int(packetBuf[8])<<8 | int(packetBuf[9])
				dataOffset = 10
			case ATYP_DOMAINNAME:
				domainLen := int(packetBuf[4])
				if packetLength < 5+domainLen+2 {
					continue
				}
				targetHost = string(packetBuf[5 : 5+domainLen])
				targetPort = int(packetBuf[5+domainLen])<<8 | int(packetBuf[5+domainLen+1])
				dataOffset = 5 + domainLen + 2
			case ATYP_IPV6:
				if packetLength < 22 {
					continue
				}
				targetHost = net.IP(packetBuf[4 : 4+16]).String()
				targetPort = int(packetBuf[20])<<8 | int(packetBuf[21])
				dataOffset = 22
			default:
				config.Logger.Printf("Unsupported UDP address type in SOCKS5 UDP header from local: %d", atyp)
				continue
			}

			once.Do(func() {
				config.Logger.Printf("UDP: %s->%s (first outbound packet of session)", remoteLocalUDPConn.LocalAddr().String(), net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
			})

			// 查缓存
			cacheKey := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
			cachedAddr, cacheHit := targetAddrCache[cacheKey]
			if !cacheHit {
				_, resolvedAddr, isDenied, resolveErr := acl.ResolveAddrWithACL(context.Background(), config.AccessCtrl, "udp", config.Localbind, cacheKey)
				if resolveErr != nil {
					if isDenied {
						config.Logger.Printf("Denied to resolve target UDP address %s:%d: %v", targetHost, targetPort, resolveErr)
					} else {
						config.Logger.Printf("Failed to resolve target UDP address %s:%d: %v", targetHost, targetPort, resolveErr)
					}
					targetAddrCache[cacheKey] = nil // 缓存失败结果
					continue
				}
				cachedAddr = resolvedAddr.(*net.UDPAddr)
				targetAddrCache[cacheKey] = cachedAddr
			}

			if cachedAddr == nil {
				continue // 之前解析失败的目标
			}

			// 4. 将 SOCKS5 UDP 包中的 DATA 部分通过 remoteLocalUDPConn 发送给目标服务器
			_, err = remoteLocalUDPConn.WriteToUDP(packetBuf[dataOffset:packetLength], cachedAddr)
			if err != nil {
				config.Logger.Printf("Error writing UDP data to target %s: %v", cachedAddr, err)
				// 这里通常不直接 return，因为可能只是单个包发送失败
				// 但如果错误是连接关闭，那也会在 ReadFromUDP/WriteToUDP 时检测到并退出
			}
		}
	}(cancelRoot)

	// Goroutine 2: 从 remoteLocalUDPConn 接收 UDP 响应，封装后通过 tunnelStream 传回本地代理
	wg.Add(1)
	go func(cancel context.CancelFunc) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				config.Logger.Printf("Recovered from panic in remote UDP receiver: %v", r)
			}
			cancel()
		}()

		// 预分配帧缓冲区: [2字节长度前缀][SOCKS5 UDP 头(最大22字节)][数据]
		frameBuf := make([]byte, 2+22+65535)
		respBuf := make([]byte, 65535) // 用于接收 UDP 响应

		for {
			select {
			case <-ctxRoot.Done():
				return
			default:
			}
			// 设置读取超时，以便在 remoteLocalUDPConn 关闭时能退出循环
			remoteLocalUDPConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			nResp, udpSrcAddr, err := remoteLocalUDPConn.ReadFromUDP(respBuf) // 从实际目标接收 UDP 响应
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					continue // 超时，继续等待
				}
				if isExpectedNetClose(err) {
					return
				}
				config.Logger.Printf("Error reading from remote local UDP: %v", err)
				return // 非临时错误或连接关闭，退出此 goroutine
			}

			// 在 frameBuf 中直接构建: [长度前缀(2)][SOCKS5 UDP 头][DATA]
			off := 2 // 预留长度前缀位置
			frameBuf[off] = SOCKS5_UDP_RSV >> 8
			frameBuf[off+1] = SOCKS5_UDP_RSV & 0xFF // RSV
			frameBuf[off+2] = SOCKS5_UDP_FRAG       // FRAG
			off += 3

			if ipv4 := udpSrcAddr.IP.To4(); ipv4 != nil {
				frameBuf[off] = ATYP_IPV4
				off++
				off += copy(frameBuf[off:], ipv4) // BND.ADDR (4 bytes)
			} else if ipv6 := udpSrcAddr.IP.To16(); ipv6 != nil {
				frameBuf[off] = ATYP_IPV6
				off++
				off += copy(frameBuf[off:], ipv6) // BND.ADDR (16 bytes)
			} else {
				config.Logger.Printf("Cannot determine ATYP for source IP %s. Skipping.", udpSrcAddr.IP)
				continue
			}

			frameBuf[off] = byte(udpSrcAddr.Port >> 8)
			frameBuf[off+1] = byte(udpSrcAddr.Port & 0xFF) // BND.PORT
			off += 2

			off += copy(frameBuf[off:], respBuf[:nResp])

			// 填入长度前缀 (不含前缀自身的2字节)
			packetLen := off - 2
			if packetLen > 65535 {
				config.Logger.Printf("Response SOCKS5 UDP packet too large (%d bytes). Dropping.", packetLen)
				continue
			}
			binary.BigEndian.PutUint16(frameBuf[0:2], uint16(packetLen))

			// 一次 Write 发送完整帧
			_, err = tunnelStream.Write(frameBuf[:off])
			if err != nil {
				config.Logger.Printf("Error writing SOCKS5 UDP response frame to tunnel stream: %v", err)
				return
			}
		}
	}(cancelRoot)

	// 等待任一 goroutine 触发 cancel，然后关闭连接强制另一个退出
	<-ctxRoot.Done()
	tunnelStream.Close()
	remoteLocalUDPConn.Close()
	wg.Wait()
}

