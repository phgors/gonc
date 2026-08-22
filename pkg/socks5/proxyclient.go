package socks5

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/netx"
	"github.com/threatexpert/gonc/v4/pkg/secure"
)

// Dialer 是代理客户端的拨号接口：DialTimeout 拨号，Listen 供 BIND 反向
// 形态（不支持的实现返回 N/A 错误）。
type Dialer interface {
	DialTimeout(network, address string, timeout time.Duration) (net.Conn, error)
	Listen(network, address string) (net.Listener, error)
}

// HttpConnectClient 是 HTTP CONNECT 形态的代理客户端。
type HttpConnectClient struct {
	Config *ProxyClientConfig
}

// NewHttpConnectClient 构造 HTTP CONNECT 客户端。
func NewHttpConnectClient(config *ProxyClientConfig) *HttpConnectClient {
	return &HttpConnectClient{
		Config: config,
	}
}

// getFullHttpHeader 逐行读至空行收取完整 HTTP 头（避免 bufio.NewReader
// 预读缓存掉隧道数据的首批字节）。
func getFullHttpHeader(conn net.Conn) (string, error) {
	result := ""
	for {
		line, err := netx.ReadString(conn, '\n', 4096)
		if err != nil {
			return "", fmt.Errorf("failed to read headers: %v", err)
		}
		result += line

		if line == "\r\n" || line == "\n" {
			break
		}
	}

	return result, nil
}

// DialTimeout 实现 HttpConnectClient 的拨号逻辑
func (c *HttpConnectClient) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	// 1. 连接HTTP代理服务器
	serverAddress := net.JoinHostPort(c.Config.ServerHost, c.Config.ServerPort)
	proxyConn, err := c.Config.dialToServer(timeout)
	if err != nil {
		return nil, fmt.Errorf("connect to HTTP proxy server %s failed: %w", serverAddress, err)
	}
	if IsSecureNegotiationNeeded(c.Config) {
		ntconfig := BuildNTConfigFromPCConfig(c.Config)
		nconn, err := secure.DoNegotiation(ntconfig, proxyConn, io.Discard)
		if err != nil {
			proxyConn.Close()
			return nil, fmt.Errorf("DoNegotiation to HTTP proxy server %s failed: %w", serverAddress, err)
		}
		proxyConn = nconn
	}

	// 2. 发送CONNECT请求
	connectReq := &http.Request{
		Method: "CONNECT",
		URL:    &url.URL{Opaque: address}, // Use Opaque for CONNECT
		Host:   address,                   // Set Host header for CONNECT
		Header: make(http.Header),
	}
	if c.Config.User != "" && c.Config.Pass != "" {
		connectReq.SetBasicAuth(c.Config.User, c.Config.Pass)
	}
	proxyConn.SetDeadline(time.Now().Add(timeout))

	err = connectReq.Write(proxyConn)
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("write HTTP CONNECT request(%s) failed: %w", serverAddress, err)
	}

	// 3. 读取HTTP代理服务器响应，不要直接bufio.NewReader(stringReader)，他可能读取过多数据并缓存在其内部
	//	需要使用自定义的getFullHttpHeader函数来确保仅仅读取完整的HTTP头部
	header, err := getFullHttpHeader(proxyConn)
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("read(%s) HTTP Header failed: %w", serverAddress, err)
	}
	stringReader := strings.NewReader(header)
	bufReader := bufio.NewReader(stringReader)
	resp, err := http.ReadResponse(bufReader, connectReq)
	if err != nil {
		proxyConn.Close()
		return nil, fmt.Errorf("read(%s) HTTP CONNECT response failed: %w", serverAddress, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		proxyConn.Close()
		return nil, fmt.Errorf("HTTP CONNECT(%s) failed with status: %s", serverAddress, resp.Status)
	}
	proxyConn.SetDeadline(time.Time{})
	return proxyConn, nil
}

// Listen 不支持（HTTP 代理无 BIND）。
func (c *HttpConnectClient) Listen(network, address string) (net.Listener, error) {
	return nil, fmt.Errorf("N/A")
}

// ProxyClient 通用代理客户端
type ProxyClient struct {
	ProxyProt string
	Dialer    Dialer // 实际的拨号器
}

// NewProxyClient 构造函数
func NewProxyClient(config *ProxyClientConfig) (*ProxyClient, error) {
	proxyProtocol := ""
	if config != nil {
		proxyProtocol = config.Prot
	}
	pc := &ProxyClient{
		ProxyProt: proxyProtocol,
	}

	switch proxyProtocol {
	case "socks5":
		pc.Dialer = NewSocks5Client(config)
	case "http":
		pc.Dialer = NewHttpConnectClient(config)
	case "":
		pc.Dialer = &DirectDialer{}
	default:
		return nil, fmt.Errorf("unsupported proxy protocol: %s", proxyProtocol)
	}
	return pc, nil
}

// DirectDialer 是直连拨号器（无代理形态的默认实现）。
type DirectDialer struct{}

// DialTimeout 直连拨号。
func (d *DirectDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}

// Listen 不支持。
func (c *DirectDialer) Listen(network, address string) (net.Listener, error) {
	return nil, fmt.Errorf("N/A")
}

// Dial 实现 ProxyClient 的拨号逻辑，委托给内部的 dialer
func (c *ProxyClient) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	if c == nil {
		return nil, fmt.Errorf("proxy client not initialized")
	}
	if c.Dialer == nil {
		return nil, fmt.Errorf("proxy client not initialized, call NewProxyClient first")
	}
	return c.Dialer.DialTimeout(network, address, timeout)
}

// Listen 委托内部拨号器（仅 SOCKS5 协议实际支持）。
func (c *ProxyClient) Listen(network, address string) (net.Listener, error) {
	if c == nil {
		return nil, fmt.Errorf("proxy client not initialized")
	}
	if c.Dialer == nil {
		return nil, fmt.Errorf("proxy client not initialized")
	}
	return c.Dialer.Listen(network, address)
}

// SupportBIND 报告代理协议是否支持 BIND（目前仅 SOCKS5）。
func (c *ProxyClient) SupportBIND() bool {
	if c == nil {
		return false
	}
	// 目前仅 SOCKS5 支持 BIND
	return c.ProxyProt == "socks5"
}

// ProxyClientConfig 是单个代理跳点的配置（协议、鉴权、传输加密、
// 上游链拨号器）。
type ProxyClientConfig struct {
	Logger           *log.Logger
	Prot, User, Pass string           //代理协议类型："socks5" 或 "http"
	TlsEnabled       bool             // -tls (bool)
	Cert             *tls.Certificate // 如果tlsEnabled是true，这个就需要用到
	Network          string           // 默认是tcp，然而如果有参数-4 -6 -u，则可能是tcp4 tcp6 udp4 udp6
	ServerHost       string           // 代理服务器地址
	ServerPort       string           // 代理服务器端口
	PresharedKey     string           // -psk <psk-string>
	KcpWithUDP       bool             // UDP 承载时叠加 KCP
	LocalAddr        net.Addr         // 本地源地址绑定
	UpstreamDialer   Dialer           // 上游拨号器，用于链式代理。nil则使用net.DialTimeout直连
}

// dialToServer 通过上游拨号器（如果有）连接到代理服务器
func (c *ProxyClientConfig) dialToServer(timeout time.Duration) (net.Conn, error) {
	serverAddress := net.JoinHostPort(c.ServerHost, c.ServerPort)
	if c.UpstreamDialer != nil {
		return c.UpstreamDialer.DialTimeout(c.Network, serverAddress, timeout)
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: c.LocalAddr,
	}
	return dialer.Dial(c.Network, serverAddress)
}

// BuildNTConfigFromPCConfig 从代理配置推导安全协商配置：TLS 映射
// tls/dtls，PSK 映射 ss/dss，UDP+KCP+PSK 启用 KCP 加密。
func BuildNTConfigFromPCConfig(config *ProxyClientConfig) *secure.NegotiationConfig {
	ntconfig := secure.NewNegotiationConfig()
	ntconfig.IsClient = true

	if config.PresharedKey != "" {
		ntconfig.KeyType = "PSK"
		ntconfig.Key = config.PresharedKey
	}

	if config.TlsEnabled {
		ntconfig.Certs = []tls.Certificate{*config.Cert}
		ntconfig.TlsSNI = config.ServerHost
	}

	if strings.HasPrefix(config.Network, "udp") {
		ntconfig.KcpWithUDP = config.KcpWithUDP
		if config.TlsEnabled {
			ntconfig.SecureLayer = "dtls"
		} else if config.KcpWithUDP && config.PresharedKey != "" {
			ntconfig.KcpEncryption = true
		} else if config.PresharedKey != "" {
			ntconfig.SecureLayer = "dss"
		}
	} else {
		if config.TlsEnabled {
			ntconfig.SecureLayer = "tls"
		} else if config.PresharedKey != "" {
			ntconfig.SecureLayer = "ss"
		}
	}
	return ntconfig
}

// IsSecureNegotiationNeeded 报告该代理配置是否需要安全协商
// （TLS / KCP / PSK 任一启用）。
func IsSecureNegotiationNeeded(config *ProxyClientConfig) bool {
	return config.TlsEnabled || config.KcpWithUDP || config.PresharedKey != ""
}

// CreateSocks5UDPClient 经 SOCKS5 代理建立 UDP 会话（P2P 中继形态的
// 传输底座）；config 为 nil 或协议/地址为空时返回 (nil, nil) 表示无中继。
func CreateSocks5UDPClient(config *ProxyClientConfig) (net.PacketConn, error) {
	if config == nil {
		return nil, nil
	}
	if config.Prot == "" || config.ServerHost == "" {
		return nil, nil
	}
	if config.Prot != "socks5" {
		return nil, fmt.Errorf("only socks5 proxy is supported for UDP")
	}
	proxyClient, err := NewProxyClient(config)
	if err != nil {
		return nil, fmt.Errorf("error create proxy client: %v", err)
	}
	conn, err := proxyClient.DialTimeout("udp", ":0", 20*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect proxy server: %v", err)
	}
	packetConn, ok := conn.(net.PacketConn)
	if !ok {
		return nil, fmt.Errorf("failed to convert socks5 connection to PacketConn")
	}
	return packetConn, nil
}

// ParseProxyURL 解析 URL 格式的代理配置
// 支持的格式:
//
//	socks5://[user:pass@]host:port[?psk=key]
//	socks5s://[user:pass@]host:port[?psk=key]   (SOCKS5 + TLS)
//	http://[user:pass@]host:port[?psk=key]       (HTTP CONNECT)
//	https://[user:pass@]host:port[?psk=key]      (HTTP CONNECT + TLS)
func ParseProxyURL(logWriter io.Writer, rawURL string) (*ProxyClientConfig, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}

	config := &ProxyClientConfig{
		Logger:  newLog(logWriter, "[:x] ", log.LstdFlags|log.Lmsgprefix),
		Network: "tcp",
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5":
		config.Prot = "socks5"
	case "socks5s":
		config.Prot = "socks5"
		config.TlsEnabled = true
	case "http", "connect":
		config.Prot = "http"
	case "https":
		config.Prot = "http"
		config.TlsEnabled = true
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", scheme)
	}

	if u.User != nil {
		config.User = u.User.Username()
		config.Pass, _ = u.User.Password()
	}

	config.ServerHost = u.Hostname()
	config.ServerPort = u.Port()
	if config.ServerHost == "" || config.ServerPort == "" {
		return nil, fmt.Errorf("proxy URL must include host and port: %s", rawURL)
	}

	// 解析 query 参数
	q := u.Query()
	if psk := q.Get("psk"); psk != "" {
		config.PresharedKey = psk
		if strings.HasPrefix(config.PresharedKey, "@") {
			config.PresharedKey, err = secure.ReadPSKFile(config.PresharedKey)
			if err != nil {
				return nil, fmt.Errorf("failed to read psk file: %v", err)
			}
		}
	}

	if config.TlsEnabled {
		config.Cert, err = secure.GenerateECDSACertificate(config.ServerHost, config.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("error generating EC certificate: %v", err)
		}
	}

	return config, nil
}

// splitProxyChain 按逗号分割代理链，但忽略 URL 中 userinfo 内的逗号
// URL 中密码含逗号时应使用 %2C 编码
// SplitProxyChain 把逗号分隔的代理链拆为逐跳 URL 清单（跳过空段，逐段去空白）。
func SplitProxyChain(chain string) []string {
	var parts []string
	current := ""
	for i := 0; i < len(chain); i++ {
		if chain[i] == ',' {
			trimmed := strings.TrimSpace(current)
			if trimmed != "" {
				parts = append(parts, trimmed)
			}
			current = ""
		} else {
			current += string(chain[i])
		}
	}
	if trimmed := strings.TrimSpace(current); trimmed != "" {
		parts = append(parts, trimmed)
	}
	return parts
}

// IsProxyURLFormat 检测 -x 参数是否为 URL 格式
func IsProxyURLFormat(s string) bool {
	return strings.Contains(s, "://")
}

// ParseProxyChainURL 解析逗号分隔的代理链 URL，返回链式 ProxyClient
// 例如: "socks5://user:pass@1.1.1.1:1080,https://2.2.2.2:8080"
func ParseProxyChainURL(logWriter io.Writer, chain string) (*ProxyClient, error) {
	return ParseProxyChainURLWithLocalAddr(logWriter, chain, nil)
}

// ParseProxyChainURLWithLocalAddr 解析代理链并指定首跳的本地源地址。
func ParseProxyChainURLWithLocalAddr(logWriter io.Writer, chain string, firstHopLocalAddr net.Addr) (*ProxyClient, error) {
	parts := SplitProxyChain(chain)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty proxy chain")
	}

	// 解析所有代理配置
	configs := make([]*ProxyClientConfig, 0, len(parts))
	for _, part := range parts {
		config, err := ParseProxyURL(logWriter, part)
		if err != nil {
			return nil, fmt.Errorf("parse proxy URL %q: %w", part, err)
		}
		if len(configs) == 0 {
			config.LocalAddr = firstHopLocalAddr
		}
		configs = append(configs, config)
	}

	// 构建链式 dialer：从第一个代理开始，每个后续代理通过前一个代理连接
	var prevDialer Dialer
	for i, config := range configs {
		if i > 0 {
			config.UpstreamDialer = prevDialer
		}
		pc, err := NewProxyClient(config)
		if err != nil {
			return nil, fmt.Errorf("create proxy client for hop %d: %w", i+1, err)
		}
		prevDialer = pc
	}

	// 返回最后一个 ProxyClient（它内部已经链式嵌套了前面所有的代理）
	return prevDialer.(*ProxyClient), nil
}
