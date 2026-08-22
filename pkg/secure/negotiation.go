// Package secure 提供连接之上的安全协商与加密层：按 NegotiationConfig 把
// 裸连接升级为 TLS/DTLS/ss/dss 加密连接（UDP 可叠加 KCP 加速），并派生
// 会话密钥材料；证书与 PSK 派生工具同包提供。
package secure

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/netx"

	"github.com/pion/dtls/v3"
	"github.com/xtaci/kcp-go/v5"
)

// NegotiationConfig 是一次安全协商的全部输入：安全层选择（tls 系列 /
// dtls / ss / dss）、证书与密钥材料、KCP 与 UDP 旋钮。原跨包可变全局量
// 已降级为默认值常量，构造时快照进本配置、每会话各持一份。
type NegotiationConfig struct {
	Label                     string            // 日志前缀标签
	IsClient                  bool              // 本端是否为客户端角色
	SecureLayer               string            // 安全层：tls/tls10…tls13/dtls/ss/dss
	Certs                     []tls.Certificate // 本端证书（TLS/DTLS）
	TlsSNI                    string            // 客户端侧 SNI
	InsecureSkipVerify        bool              // 跳过对端证书校验（自签场景）
	KcpWithUDP                bool              // UDP 承载时叠加 KCP 会话
	KcpEncryption             bool              //是否开启kcp加密
	FramedTCP                 bool              // TCP 叠加长度帧层（可优雅关闭）
	Key                       string            // 密钥材料（语义由 KeyType 决定）
	KeyType                   string            // ECDHE or PSK
	ErrorOnFailKeyingMaterial bool              //如果keyingMaterial异常，协商要报错
	UdpOutputBlockSize        int               // UDP 出块大小（KCP MTU 据此推导）
	KcpWindowSize             int               // KCP 收发窗口
	KeepAlive                 int               // TCP keepalive 秒数（0 关闭）
	UdpKeepAlivePayload       string            // UDP 心跳载荷
	KCPIdleTimeoutSecond      int               // KCP 会话空闲超时
	KcpUpdateInterval         int               // KCP 更新间隔（ms）
	UDPIdleTimeoutSecond      int               // 裸 UDP 包装的空闲超时
	ReadIdleTimeoutSecond     int               // 协商阶段读超时（0 用默认 20s）
	DisableGracefulClose      bool              // 帧层不发送 EOF 优雅关闭帧
	// LayerOrder 是 UDP 路径的叠加顺序：空值维持 v3 默认（安全层在下、
	// KCP 叠在其上，即 KCP-over-DTLS/dss，此时 KcpEncryption 的派生值是
	// keyingMaterial 终值）；LayerOrderKCPUnderTLS 则先建 KCP 会话再在其
	// 上做 TLS 握手（要求 KcpWithUDP 且 SecureLayer 为 tls 族，此时 TLS
	// 导出材料成功后覆盖 KcpEncryption 派生值作为终值）。
	LayerOrder string
	// DeriveAlgorithm 是 PSK 证书互验的派生算法：空值/“ECDSA” 维持 v3
	// 默认（DeriveECDSAPrivateKey）；“RSA” 用 DeriveRSAPrivateKey 派生
	// RSA 2048（证书须配套 GenerateRSAPSKCertificate 生成）。
	DeriveAlgorithm string
	// CipherSuites 是 TLS 套件白名单（透传 crypto/tls）：空值维持 v3 全量
	// 套件；非空时仅允许清单内套件协商（建议取 ModernCipherSuiteIDs）。
	CipherSuites []uint16
}

// LayerOrderKCPUnderTLS 表示 UDP 路径先建 KCP 会话、再在其上做 TLS 握手
// 的叠加顺序（与默认的安全层在下、KCP 在上互补）。
const LayerOrderKCPUnderTLS = "kcp-under-tls"

// 协商旋钮的默认值常量：原跨包可变全局量降级而来，构造时快照进
// NegotiationConfig，每会话各自持有一份、互不渗透。
const (
	// DefaultKCPIdleTimeoutSecond 是 KCP 会话空闲超时秒数默认值。
	DefaultKCPIdleTimeoutSecond = 41
	// DefaultUDPIdleTimeoutSecond 是裸 UDP 包装空闲超时秒数默认值。
	DefaultUDPIdleTimeoutSecond = 60 * 5
	// DefaultUdpOutputBlockSize 是 UDP 出块大小默认值（KCP MTU 据此推导）。
	DefaultUdpOutputBlockSize = 1320
	// DefaultKcpUpdateInterval 是 KCP 更新间隔默认值（毫秒）。
	DefaultKcpUpdateInterval = 20
	// DefaultKcpWindowSize 是 KCP 收发窗口默认值。
	DefaultKcpWindowSize = 1500
	// DefaultUdpKeepAlivePayload 是 UDP 心跳载荷默认值。
	DefaultUdpKeepAlivePayload = "ping\n"
)

// NewNegotiationConfig 构造一份旋钮为默认值的协商配置。
func NewNegotiationConfig() *NegotiationConfig {
	return &NegotiationConfig{
		InsecureSkipVerify:   true,
		UdpOutputBlockSize:   DefaultUdpOutputBlockSize,
		KcpWindowSize:        DefaultKcpWindowSize,
		UdpKeepAlivePayload:  DefaultUdpKeepAlivePayload,
		KCPIdleTimeoutSecond: DefaultKCPIdleTimeoutSecond,
		KcpUpdateInterval:    DefaultKcpUpdateInterval,
		UDPIdleTimeoutSecond: DefaultUDPIdleTimeoutSecond,
	}
}

// NegotiatedConn 是协商完成的加密连接：ConnLayers 按栈序持有从顶层到
// 原始连接的每一层，Close 一次收拢；对外经 TopLayer 呈现为普通 net.Conn。
type NegotiatedConn struct {
	ctx                  context.Context
	cancel               context.CancelFunc
	closeOnce            sync.Once
	closeMu              sync.Mutex
	closed               bool
	Config               *NegotiationConfig
	KeyingMaterial       [32]byte   // 协商派生的密钥材料（ECDHE 导出或 PSK 派生）
	TopLayer             net.Conn   // 对外暴露的顶层连接
	ConnStack            []string   // 各层名称（tls/dtls/ss/kcp/framed…）
	ConnLayers           []net.Conn // 自顶层到原始连接的全部层
	IsUDP                bool
	IsFramed             bool
	WithKCP              bool
	MQTTHelloCtrlPayload string // 会合 hello 的控制段载荷（透传给宿主应用）
	MQTTHelloAppPayload  string // 会合 hello 的应用段载荷
	OnClose              func()
}

// Close 关闭协商连接：取消会话上下文、关闭全部层，并执行 AddOnClose
// 登记的回调（幂等）。
func (nconn *NegotiatedConn) Close() error {
	var onCloseCallback func()

	nconn.closeOnce.Do(func() {
		nconn.closeMu.Lock()
		nconn.closed = true

		cancel := nconn.cancel
		connLayers := nconn.ConnLayers
		onCloseCallback = nconn.OnClose

		nconn.OnClose = nil
		nconn.ctx = nil
		nconn.cancel = nil
		nconn.closeMu.Unlock()

		if cancel != nil {
			cancel()
		}
		for _, c := range connLayers {
			_ = c.Close()
		}
	})

	if onCloseCallback != nil {
		onCloseCallback()
	}
	return nil
}

// AddOnClose 登记连接关闭时执行一次的回调（后登记的先执行）。
func (nconn *NegotiatedConn) AddOnClose(callback func()) {
	if callback == nil {
		return
	}

	nconn.closeMu.Lock()
	if nconn.closed {
		nconn.closeMu.Unlock()
		return
	}
	previous := nconn.OnClose
	nconn.OnClose = func() {
		callback()
		if previous != nil {
			previous()
		}
	}
	nconn.closeMu.Unlock()
}

// Read 从顶层连接读取数据。
func (nconn *NegotiatedConn) Read(b []byte) (int, error) {
	return nconn.TopLayer.Read(b)
}

// Write 向顶层连接写入数据。
func (nconn *NegotiatedConn) Write(b []byte) (int, error) {
	return nconn.TopLayer.Write(b)
}

// CloseWrite 结束本端写入（顶层连接支持时透传）。
func (nconn *NegotiatedConn) CloseWrite() error {
	if cw, ok := nconn.TopLayer.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nconn.TopLayer.Close()
}

// LocalAddr 返回底层原始连接的本地地址。
func (nconn *NegotiatedConn) LocalAddr() net.Addr {
	return nconn.TopLayer.LocalAddr()
}

// RemoteAddr 返回底层原始连接的对端地址。
func (nconn *NegotiatedConn) RemoteAddr() net.Addr {
	return nconn.TopLayer.RemoteAddr()
}

// SetDeadline 设置读写整体截止时间。
func (nconn *NegotiatedConn) SetDeadline(t time.Time) error {
	return nconn.TopLayer.SetDeadline(t)
}

// SetReadDeadline 设置读截止时间。
func (nconn *NegotiatedConn) SetReadDeadline(t time.Time) error {
	return nconn.TopLayer.SetReadDeadline(t)
}

// SetWriteDeadline 设置写截止时间。
func (nconn *NegotiatedConn) SetWriteDeadline(t time.Time) error {
	return nconn.TopLayer.SetWriteDeadline(t)
}

// DoNegotiation 是 DoNegotiationContext 的后台上下文便捷形态。
func DoNegotiation(cfg *NegotiationConfig, rawconn net.Conn, logWriter io.Writer) (*NegotiatedConn, error) {
	if logWriter == nil {
		logWriter = io.Discard
	}
	return DoNegotiationContext(context.Background(), cfg, rawconn, log.New(logWriter, "", 0))
}

// DoNegotiationContext 在原始连接上协商并叠加安全层：按 SecureLayer 建立
// TLS/DTLS/ss/dss 加密层，UDP 视需要叠加 KCP 会话（否则 BoundUDP 保活
// 包装），TCP 视需要叠加长度帧层；产出以 TopLayer 为出口的 NegotiatedConn。
//
// 上游: easyp2p.p2pSecureNegotiation（P2P 协商）与独立监听/拨号形态
// 下游: doTLS / doDTLS / NewSecureStreamConn·NewSecurePacketConn（ss/dss）→
//
//	doKCP / netx.BoundUDPConn / netx.FramedConn
//
// 不变量: 失败时除原始连接外的全部中间层必须关闭（原始连接归还调用方
//
//	处置）；成功后各层生命周期统一由 NegotiatedConn.Close 收拢
func DoNegotiationContext(parent context.Context, cfg *NegotiationConfig, rawconn net.Conn, logger *log.Logger) (result *NegotiatedConn, err error) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	nconn := &NegotiatedConn{
		Config:     cfg,
		ConnLayers: []net.Conn{rawconn},
	}
	var connStack []string
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		if nconn.cancel == nil {
			cancel()
			for i, c := range nconn.ConnLayers {
				if i != len(nconn.ConnLayers)-1 { // 最后一个连接是原始连接，发送错误时不关闭，还给调用者处置
					c.Close()
				}
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("negotiation canceled before start: %w", err)
	}

	if strings.HasPrefix(rawconn.LocalAddr().Network(), "udp") {
		nconn.IsUDP = true
		configUDPConn(rawconn)
	} else {
		configTCPKeepalive(rawconn, cfg.KeepAlive)
	}

	timeout_sec := 20
	if cfg.ReadIdleTimeoutSecond > 0 {
		timeout_sec = cfg.ReadIdleTimeoutSecond
	}
	ctxTimeout, cancelTimeout := context.WithTimeout(ctx, time.Duration(timeout_sec)*time.Second)
	defer cancelTimeout()
	var keyingMaterial [32]byte

	// LayerOrder 合法性前置校验：kcp-under-tls 仅在 UDP+KCP+tls 族下可用
	kcpUnderTLS := nconn.IsUDP && cfg.KcpWithUDP && cfg.LayerOrder == LayerOrderKCPUnderTLS
	switch cfg.LayerOrder {
	case "":
	case LayerOrderKCPUnderTLS:
		if !kcpUnderTLS || !strings.HasPrefix(cfg.SecureLayer, "tls") {
			return nil, fmt.Errorf("LayerOrder %q requires UDP + KcpWithUDP + tls SecureLayer", cfg.LayerOrder)
		}
	default:
		return nil, fmt.Errorf("unknown LayerOrder: %q", cfg.LayerOrder)
	}
	switch {
	case kcpUnderTLS:
		// KCP 会话先建（doKCP 已为 tls 预留 MTU），TLS 握手压在其上
		kcp_handshake_timeout_sec := 30
		if cfg.ReadIdleTimeoutSecond > 0 {
			kcp_handshake_timeout_sec = cfg.ReadIdleTimeoutSecond
		}
		sess_kcp, err := doKCP(ctx, cfg, nconn.ConnLayers[0], time.Duration(kcp_handshake_timeout_sec)*time.Second, logger)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				err = ctxErr
			}
			return nil, fmt.Errorf("failed to establish KCP session: %w", err)
		}
		if cfg.KcpEncryption {
			k, err := DerivePSK(cfg.Key)
			if err != nil {
				return nil, fmt.Errorf("failed to derive key for keyingMaterial: %w", err)
			}
			copy(keyingMaterial[:], k)
		}
		nconn.ConnLayers = append([]net.Conn{sess_kcp}, nconn.ConnLayers...)
		nconn.WithKCP = true
		connStack = append(connStack, "kcp")

		conn_tls, err := doTLS(ctxTimeout, cfg, nconn.ConnLayers[0], &keyingMaterial, logger)
		if err != nil {
			if ctxErr := ctxTimeout.Err(); ctxErr != nil {
				err = ctxErr
			}
			return nil, fmt.Errorf("failed to establish TLS connection: %w", err)
		}
		nconn.ConnLayers = append([]net.Conn{conn_tls}, nconn.ConnLayers...)
		connStack = append(connStack, cfg.SecureLayer)
	case strings.HasPrefix(cfg.SecureLayer, "tls"):
		conn_tls, err := doTLS(ctxTimeout, cfg, nconn.ConnLayers[0], &keyingMaterial, logger)
		if err != nil {
			if ctxErr := ctxTimeout.Err(); ctxErr != nil {
				err = ctxErr
			}
			return nil, fmt.Errorf("failed to establish TLS connection: %w", err)
		}
		nconn.ConnLayers = append([]net.Conn{conn_tls}, nconn.ConnLayers...)
		connStack = append(connStack, cfg.SecureLayer)
	case cfg.SecureLayer == "dtls":
		conn_dtls, err := doDTLS(ctxTimeout, cfg, nconn.ConnLayers[0], &keyingMaterial, logger)
		if err != nil {
			if ctxErr := ctxTimeout.Err(); ctxErr != nil {
				err = ctxErr
			}
			return nil, fmt.Errorf("failed to establish DTLS connection: %w", err)
		}
		nconn.ConnLayers = append([]net.Conn{conn_dtls}, nconn.ConnLayers...)
		connStack = append(connStack, cfg.SecureLayer)
	case cfg.SecureLayer == "ss" || cfg.SecureLayer == "dss":
		switch cfg.KeyType {
		case "ECDHE":
			copy(keyingMaterial[:], []byte(cfg.Key))
		case "PSK":
			k, err := DerivePSK(cfg.Key)
			if err != nil {
				return nil, fmt.Errorf("failed to derive key for secure stream: %w", err)
			}
			copy(keyingMaterial[:], k)
		default:
			return nil, fmt.Errorf("missing key type for secure stream")
		}

		if cfg.SecureLayer == "dss" {
			connss, err := NewSecurePacketConn(nconn.ConnLayers[0], keyingMaterial)
			if err != nil {
				return nil, fmt.Errorf("failed to create secure packet connection: %w", err)
			}
			nconn.ConnLayers = append([]net.Conn{connss}, nconn.ConnLayers...)
			logger.Printf("%sCommunication(Datagram) is encrypted(%s) with AES.\n", cfg.Label, cfg.KeyType)
		} else {
			connss, err := NewSecureStreamConn(nconn.ConnLayers[0], keyingMaterial)
			if err != nil {
				return nil, fmt.Errorf("failed to create secure stream connection: %w", err)
			}
			nconn.ConnLayers = append([]net.Conn{connss}, nconn.ConnLayers...)
			logger.Printf("%sCommunication(Stream) is encrypted(%s) with AES.\n", cfg.Label, cfg.KeyType)
		}
		connStack = append(connStack, cfg.SecureLayer)
	default:
	}

	if nconn.IsUDP {
		if cfg.KcpWithUDP && !kcpUnderTLS {
			kcp_handshake_timeout_sec := 30
			if cfg.ReadIdleTimeoutSecond > 0 {
				kcp_handshake_timeout_sec = cfg.ReadIdleTimeoutSecond
			}
			sess_kcp, err := doKCP(ctx, cfg, nconn.ConnLayers[0], time.Duration(kcp_handshake_timeout_sec)*time.Second, logger)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					err = ctxErr
				}
				return nil, fmt.Errorf("failed to establish KCP session: %w", err)
			}
			if cfg.KcpEncryption {
				k, err := DerivePSK(cfg.Key)
				if err != nil {
					return nil, fmt.Errorf("failed to derive key for keyingMaterial: %w", err)
				}
				copy(keyingMaterial[:], k)
			}
			nconn.ConnLayers = append([]net.Conn{sess_kcp}, nconn.ConnLayers...)
			nconn.WithKCP = true
			connStack = append(connStack, "kcp")
		} else {
			isWrappered := false
			if nconn, ok := rawconn.(*NegotiatedConn); ok {
				if len(nconn.ConnStack) > 0 {
					isWrappered = true
				}
			}
			if !isWrappered {
				pktconn := netx.NewPacketConnWrapper(nconn.ConnLayers[0], nconn.ConnLayers[0].RemoteAddr())

				if cfg.KeepAlive > 0 {
					startUDPKeepAlive(ctx, pktconn, nconn.ConnLayers[0].RemoteAddr(),
						[]byte(cfg.UdpKeepAlivePayload),
						time.Duration(cfg.KeepAlive)*time.Second, make(chan time.Duration, 1))
				}

				buconn := netx.NewBoundUDPConn(pktconn, nconn.ConnLayers[0].RemoteAddr().String(), false)
				if cfg.UDPIdleTimeoutSecond != 0 {
					buconn.SetIdleTimeout(time.Duration(cfg.UDPIdleTimeoutSecond) * time.Second)
				}
				nconn.ConnLayers = append([]net.Conn{buconn}, nconn.ConnLayers...)
			}
		}
	} else {
		if cfg.FramedTCP {
			framedConn := netx.NewFramedConnWithOptions(
				nconn.ConnLayers[0],
				nconn.ConnLayers[0],
				netx.FramedConnOptions{DisableGracefulClose: cfg.DisableGracefulClose},
			)
			nconn.ConnLayers = append([]net.Conn{framedConn}, nconn.ConnLayers...)
			connStack = append(connStack, "framed")
			nconn.IsFramed = true
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("negotiation canceled before completion: %w", err)
	}

	nconn.ctx = ctx
	nconn.cancel = cancel
	nconn.TopLayer = nconn.ConnLayers[0]
	nconn.ConnStack = connStack
	nconn.KeyingMaterial = keyingMaterial
	// logger.Printf("%skeyingMaterial: %x\n", cfg.Label, keyingMaterial)
	return nconn, nil
}

// modernCipherSuiteIDs 是 AEAD 白名单（ECDHE AES-GCM、ChaCha20-Poly1305
// 与 TLS 1.3 套件）。Go 1.25 的 tls.CipherSuites() 含 ECDHE-CBC 套件，
// 不能直接透传，故显式枚举。
var modernCipherSuiteIDs = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_AES_256_GCM_SHA384,
	tls.TLS_CHACHA20_POLY1305_SHA256,
}

// ModernCipherSuiteIDs 返回现代 TLS 套件白名单（仅 AEAD：AES-GCM 与
// ChaCha20-Poly1305），可直接填入 NegotiationConfig.CipherSuites。
func ModernCipherSuiteIDs() []uint16 {
	return append([]uint16(nil), modernCipherSuiteIDs...)
}

// doTLS 执行 TLS 握手（角色按 IsClient）：开放全量套件、版本由
// SecureLayer 收窄（tls10…tls13）；PSK 形态叠加证书互验；成功后导出
// 32 字节 keying material。
func doTLS(ctx context.Context, config *NegotiationConfig, conn net.Conn, storeKeyingMaterial *[32]byte, logger *log.Logger) (net.Conn, error) {
	// 获取所有安全加密套件
	safeCiphers := tls.CipherSuites()
	// 获取所有不安全加密套件
	insecureCiphers := tls.InsecureCipherSuites()
	// 合并两个列表
	var allCiphers []uint16
	for _, cipher := range safeCiphers {
		allCiphers = append(allCiphers, cipher.ID)
	}
	for _, cipher := range insecureCiphers {
		allCiphers = append(allCiphers, cipher.ID)
	}

	// 创建 TLS 配置
	tlsConfig := &tls.Config{
		CipherSuites:             allCiphers,
		InsecureSkipVerify:       config.InsecureSkipVerify,
		MinVersion:               tls.VersionTLS10, // 至少 TLSv1
		MaxVersion:               tls.VersionTLS13, // 最大支持 TLSv1.3
		PreferServerCipherSuites: true,             // 优先使用服务器的密码套件
	}
	// 套件白名单旋钮：非空时透传 crypto/tls（覆盖全量默认）
	if len(config.CipherSuites) > 0 {
		tlsConfig.CipherSuites = config.CipherSuites
	}
	if config.SecureLayer == "tls10" {
		tlsConfig.MinVersion = tls.VersionTLS10
		tlsConfig.MaxVersion = tls.VersionTLS10
	}
	if config.SecureLayer == "tls11" {
		tlsConfig.MinVersion = tls.VersionTLS11
		tlsConfig.MaxVersion = tls.VersionTLS11
	}
	if config.SecureLayer == "tls12" {
		tlsConfig.MinVersion = tls.VersionTLS12
		tlsConfig.MaxVersion = tls.VersionTLS12
	}
	if config.SecureLayer == "tls13" {
		tlsConfig.MinVersion = tls.VersionTLS13
		tlsConfig.MaxVersion = tls.VersionTLS13
	}
	// 使用 TLS 握手
	var conn_tls *tls.Conn
	var certs = config.Certs

	if !config.IsClient {
		tlsConfig.Certificates = config.Certs
		if config.Key != "" && config.KeyType == "PSK" {
			tlsConfig.ClientAuth = tls.RequireAnyClientCert
			tlsConfig.VerifyPeerCertificate = VerifyPeerCertificateByPSKWithAlgorithm(config.Key, config.DeriveAlgorithm)
			logger.Printf("%sPerforming TLS-S handshake (PSK-based mutual authentication)...\n", config.Label)
		} else {
			logger.Printf("%sPerforming TLS-S handshake...\n", config.Label)
		}
		conn_tls = tls.Server(conn, tlsConfig)
	} else {
		tlsConfig.ServerName = config.TlsSNI
		if config.Key != "" && config.KeyType == "PSK" {
			tlsConfig.Certificates = certs
			tlsConfig.VerifyPeerCertificate = VerifyPeerCertificateByPSKWithAlgorithm(config.Key, config.DeriveAlgorithm)
			logger.Printf("%sPerforming TLS-C handshake (PSK-based mutual authentication)...\n", config.Label)
		} else {
			logger.Printf("%sPerforming TLS-C handshake...\n", config.Label)
		}
		conn_tls = tls.Client(conn, tlsConfig)
	}
	if err := conn_tls.HandshakeContext(ctx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		conn_tls.Close()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		conn_tls.Close()
		return nil, err
	}

	logger.Printf("%sTLS handshake completed successfully\n", config.Label)

	if storeKeyingMaterial != nil {
		state := conn_tls.ConnectionState()
		label := "EXPERIMENTAL-SERVER-KEY"
		keyingMaterial, err := state.ExportKeyingMaterial(label, nil, 32)
		if err != nil {
			if config.ErrorOnFailKeyingMaterial {
				conn_tls.Close()
				return nil, fmt.Errorf("failed to export keying material: %w", err)
			}
		} else {
			copy(storeKeyingMaterial[:], keyingMaterial)
		}
	}
	return conn_tls, nil
}

// doDTLS 在 PacketConn 包装上执行 DTLS 握手（pion 实现，套件集与
// crypto/tls 不同）。pion 的 HandshakeContext 与 SetDeadline 各有缺陷，
// 另在底层 conn 上设握手截止时间兜底；ECONNREFUSED 按 500ms 重试。
func doDTLS(ctx context.Context, config *NegotiationConfig, conn net.Conn, storeKeyingMaterial *[32]byte, logger *log.Logger) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 支持的 CipherSuites（pion 这里和 crypto/tls 不同）
	allCiphers := []dtls.CipherSuiteID{
		dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		dtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	}

	// DTLS 配置
	dtlsConfig := &dtls.Config{
		CipherSuites:         allCiphers,
		InsecureSkipVerify:   config.InsecureSkipVerify,
		ExtendedMasterSecret: dtls.RequireExtendedMasterSecret,
		FlightInterval:       2 * time.Second,
	}

	// DTLS Server / Client 模式
	var dtlsConn *dtls.Conn
	var err error
	pktconn := netx.NewPacketConnWrapper(conn, conn.RemoteAddr())

	if !config.IsClient {
		dtlsConfig.Certificates = config.Certs
		if config.Key != "" && config.KeyType == "PSK" {
			dtlsConfig.ClientAuth = dtls.RequireAnyClientCert
			dtlsConfig.VerifyPeerCertificate = VerifyPeerCertificateByPSKWithAlgorithm(config.Key, config.DeriveAlgorithm)
			logger.Printf("%sPerforming DTLS-S handshake (PSK-based mutual authentication)...\n", config.Label)
		} else {
			logger.Printf("%sPerforming DTLS-S handshake...\n", config.Label)
		}
		dtlsConn, err = dtls.Server(pktconn, conn.RemoteAddr(), dtlsConfig)
	} else {
		dtlsConfig.ServerName = config.TlsSNI
		if config.Key != "" && config.KeyType == "PSK" {
			dtlsConfig.Certificates = config.Certs
			dtlsConfig.VerifyPeerCertificate = VerifyPeerCertificateByPSKWithAlgorithm(config.Key, config.DeriveAlgorithm)
			logger.Printf("%sPerforming DTLS-C handshake (PSK-based mutual authentication)...\n", config.Label)
		} else {
			logger.Printf("%sPerforming DTLS-C handshake...\n", config.Label)
		}
		dtlsConn, err = dtls.Client(pktconn, conn.RemoteAddr(), dtlsConfig)
	}
	if err != nil {
		return nil, fmt.Errorf("DTLS initialization failed: %w", err)
	}

	//dtlsConn.HandshakeContext似乎有bug，无法在ctx取消后返回，
	//dtlsConn.SetDeadline似乎也有bug
	//这里从conn加一个SetDeadline
	handshakeDeadline := time.Now().Add(20 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(handshakeDeadline) {
		handshakeDeadline = deadline
	}
	_ = conn.SetDeadline(handshakeDeadline)
	defer conn.SetDeadline(time.Time{})
	firstRefusedLogged := false
	for {
		if err := ctx.Err(); err != nil {
			dtlsConn.Close()
			return nil, err
		}
		if err = dtlsConn.HandshakeContext(ctx); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				dtlsConn.Close()
				return nil, ctxErr
			}
			if netx.IsConnRefused(err) {
				if !firstRefusedLogged {
					logger.Printf("ECONNREFUSED during handshake\n")
					firstRefusedLogged = true
				}
				if waitErr := netx.WaitContext(ctx, 500*time.Millisecond); waitErr != nil {
					dtlsConn.Close()
					return nil, waitErr
				}
				continue
			}
			dtlsConn.Close()
			return nil, fmt.Errorf("DTLS handshake failed: %w", err)
		}
		if err := ctx.Err(); err != nil {
			dtlsConn.Close()
			return nil, err
		}
		break
	}

	logger.Printf("%sDTLS handshake completed successfully\n", config.Label)

	if storeKeyingMaterial != nil {
		state, ok := dtlsConn.ConnectionState()
		if !ok {
			if config.ErrorOnFailKeyingMaterial {
				dtlsConn.Close()
				return nil, fmt.Errorf("failed to get DTLS connection state: %w", err)
			}
		} else {
			label := "EXPERIMENTAL-SERVER-KEY"
			keyingMaterial, err := state.ExportKeyingMaterial(label, nil, 32)
			if err != nil {
				if config.ErrorOnFailKeyingMaterial {
					dtlsConn.Close()
					return nil, fmt.Errorf("failed to export keying material: %w", err)
				}
			} else {
				copy(storeKeyingMaterial[:], keyingMaterial)
			}
		}
	}
	return dtlsConn, nil
}

// createKCPBlockCrypt 以 PBKDF2(sha1, 1024 轮) 从口令派生 32 字节密钥
// 构建 KCP 的 AES 块加密器（PSK 形态）。
func createKCPBlockCrypt(passphrase string, salt []byte) (kcp.BlockCrypt, error) {
	// 使用 PBKDF2 派生 32 字节密钥
	key, err := pbkdf2.Key(sha1.New, passphrase, salt, 1024, 32)
	if err != nil {
		return nil, fmt.Errorf("pbkdf2 key derivation failed: %v", err)
	}

	// 使用派生密钥创建 AES 加密器
	blockCrypt, err := kcp.NewAESBlockCrypt(key)
	if err != nil {
		return nil, fmt.Errorf("kcp NewAESBlockCrypt failed: %v", err)
	}

	return blockCrypt, nil
}

// createKCPBlockCryptFromKey 直接以 32 字节密钥构建 KCP 块加密器
// （ECDHE 形态，密钥来自协商结果）。
func createKCPBlockCryptFromKey(key []byte) (kcp.BlockCrypt, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("invalid key length: expected 32, got %d", len(key))
	}
	blockCrypt, err := kcp.NewAESBlockCrypt(key[:]) // key[:] 转为 []byte
	if err != nil {
		return nil, fmt.Errorf("kcp NewAESBlockCrypt failed: %v", err)
	}
	return blockCrypt, nil
}

// doKCP 在 UDP 连接上建立 KCP 会话（可选块加密）并以 HELLO 完成简单
// 握手，最外层再包 FramedConn 提供优雅关闭。
// 1、建立message模式的KCP，传进来的conn背后通常是个UDPConn，这里不希望封装后变成会粘包的net.Conn。
// 2、因为Close KCP会话对方无感知的问题，这里会再封装一层netx.FramedConn，每次发送的数据都增加2字节的长度头，所以结束时对方还可以收到个长度为0的EOF帧
// 3、ctx负责整个会话总体生命周期的，不仅是握手阶段，因为它还传递给了startUDPKeepAlive，保持心跳
func doKCP(ctx context.Context, config *NegotiationConfig, conn net.Conn, timeout time.Duration, logger *log.Logger) (net.Conn, error) {
	var sess *kcp.UDPSession
	var err error
	var blockCrypt kcp.BlockCrypt
	if config.KcpEncryption {
		switch config.KeyType {
		case "ECDHE":
			blockCrypt, err = createKCPBlockCryptFromKey([]byte(config.Key))
			if err != nil {
				return nil, fmt.Errorf("failed to create KCP block crypt: %w", err)
			}
		case "PSK":
			blockCrypt, err = createKCPBlockCrypt(config.Key, []byte("1234567890abcdef"))
			if err != nil {
				return nil, fmt.Errorf("failed to create KCP block crypt: %w", err)
			}
		}
	}

	// 通知keepalive调整间隔
	intervalChange := make(chan time.Duration, 1)

	// 启动 keepalive

	pktconn := netx.NewPacketConnWrapper(conn, conn.RemoteAddr())
	startUDPKeepAlive(ctx, pktconn, conn.RemoteAddr(), []byte(config.UdpKeepAlivePayload), 2*time.Second, intervalChange)
	buconn := netx.NewBoundUDPConn(pktconn, conn.RemoteAddr().String(), false)
	if config.KCPIdleTimeoutSecond > 0 {
		buconn.SetIdleTimeout(time.Duration(config.KCPIdleTimeoutSecond) * time.Second)
	}

	if !config.IsClient {
		if blockCrypt == nil {
			logger.Printf("%sPerforming KCP-S handshake...\n", config.Label)
		} else {
			logger.Printf("%sPerforming encrypted(%s) KCP-S handshake...\n", config.Label, config.KeyType)
		}
	} else {
		if blockCrypt == nil {
			logger.Printf("%sPerforming KCP-C handshake...\n", config.Label)
		} else {
			logger.Printf("%sPerforming encrypted(%s) KCP-C handshake...\n", config.Label, config.KeyType)
		}
	}
	sess, err = kcp.NewConn4(0, conn.RemoteAddr(), blockCrypt, 10, 3, true, buconn)
	if err != nil {
		return nil, fmt.Errorf("failed to create(NewConn) KCP connection: %w", err)
	}

	// 简单握手
	handshake := []byte("HELLO")
	if err := ctx.Err(); err != nil {
		sess.Close()
		return nil, err
	}
	_, err = sess.Write(handshake)
	if err != nil {
		sess.Close()
		return nil, fmt.Errorf("failed to send handshake(HELLO): %w", err)
	}

	buf := make([]byte, len(handshake))
	n, err := netx.ReadFullWithContext(ctx, sess, buf, timeout, 250*time.Millisecond)
	if err != nil {
		sess.Close()
		return nil, fmt.Errorf("failed to receive handshake(HELLO): %w", err)
	}
	if n != len(handshake) || !bytes.Equal(buf, handshake) {
		sess.Close()
		return nil, fmt.Errorf("invalid handshake response: %q", buf[:n])
	}

	logger.Printf("%sKCP handshake completed successfully\n", config.Label)

	// 取消超时（恢复成无超时）
	sess.SetReadDeadline(time.Time{})

	// 告诉keep alive协程，把间隔调成13秒
	select {
	case intervalChange <- 13 * time.Second:
	default:
	}

	sess.SetNoDelay(1, config.KcpUpdateInterval, 2, 1)
	sess.SetWindowSize(config.KcpWindowSize, config.KcpWindowSize)
	//kcp header 24字节SetMtu时就暗含其中。但实际发出包可能还多出28字节。根据情况把mtu再调小，防止超过udpOutputBlockSize
	mtu := config.UdpOutputBlockSize - 8 // 8: fecHeaderSizePlus2
	if blockCrypt != nil {
		mtu -= 20 //20: nonceSize+crcSize
	}
	if strings.Contains(config.SecureLayer, "tls") {
		mtu -= 60
	}
	mtu -= 2         //KCPStreamConn: len header
	sess.SetMtu(mtu) //如果用户-udp-size设置的值比较大，超过KCP内部限制的1500，会设置失败。

	return netx.NewFramedConnWithOptions(
		sess,
		sess,
		netx.FramedConnOptions{DisableGracefulClose: config.DisableGracefulClose},
	), nil
}

// configTCPKeepalive 按秒数配置 TCP keepalive（约半数时长起探，间隔 5s）。
func configTCPKeepalive(conn net.Conn, keepAlive int) {
	if keepAlive > 0 {
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			ka := net.KeepAliveConfig{
				Enable:   true,
				Idle:     time.Duration(1+keepAlive/2) * time.Second, // 空闲多久后开始探测
				Count:    1 + (keepAlive / 2 / 5),                    // 最多发几次探测包
				Interval: 5 * time.Second,                            // 探测包之间的间隔
			}
			_ = tcpConn.SetKeepAliveConfig(ka)

		}
	}
}

// configUDPConn 调大 UDP socket 收发缓冲（各 512KB）。
func configUDPConn(conn net.Conn) {
	udpConn, ok := conn.(*net.UDPConn)
	if ok {
		_ = udpConn.SetReadBuffer(512 * 1024)
		_ = udpConn.SetWriteBuffer(512 * 1024)
	}
}

// startUDPKeepAlive 起协程按间隔向对端发心跳包；intervalChange 通道可
// 动态调整间隔（如 KCP 握手完成后放宽到 13s），写失败不退出。
func startUDPKeepAlive(ctx context.Context, conn net.PacketConn, raddr net.Addr, data []byte, initInterval time.Duration, intervalChange <-chan time.Duration) {

	go func() {
		keepAliveInterval := initInterval
		ticker := time.NewTicker(keepAliveInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case newInterval := <-intervalChange:
				ticker.Stop()
				keepAliveInterval = newInterval
				ticker = time.NewTicker(keepAliveInterval)
			case <-ticker.C:
				// 心跳尽力而为：失败不退出，继续重试
				_, _ = conn.WriteTo(data, raddr)
			}
		}
	}()
}
