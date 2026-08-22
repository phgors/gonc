package apps

import (
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v4/internal/termout"
	"github.com/threatexpert/gonc/v4/pkg/acl"
	"github.com/threatexpert/gonc/v4/pkg/netx"
	"github.com/threatexpert/gonc/v4/pkg/secure"
	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

// VERSION 1.1.0 (Refactored)

// AppS5SConfig 是 :s5s（SOCKS5/HTTP 服务端应用）的运行配置。
type AppS5SConfig struct {
	Logger         *log.Logger
	Username       string // 用户名/密码鉴权（留空即免鉴权）
	Password       string
	EnableConnect  bool                // 开放 SOCKS5 CONNECT 命令
	EnableUDP      bool                // 开放 UDP ASSOCIATE
	EnableBind     bool                // 开放 SOCKS5 BIND 命令
	Localbind      []string            // 出站连接的本地源地址清单
	ServerIP       string              // BIND/UDP ASSOCIATE 对外通告地址
	AccessCtrl     *acl.ACL            // 出网 ACL
	EnableSocks5   bool                // 提供 SOCKS5 协议入口
	EnableHTTP     bool                // 提供 HTTP 代理入口
	UpstreamProxy  string              // 上游代理链原始串（仅 TCP CONNECT 转发）
	UpstreamClient *socks5.ProxyClient // 上游代理链客户端（UpstreamProxy 解析产物）
}

// s5sSpec 是 :s5s 应用的结构化输入。
type s5sSpec struct {
	Auth          string
	EnableConnect bool
	EnableUDP     bool
	EnableBind    bool
	EnableSocks5  bool
	EnableHTTP    bool
	Upstream      string
	LocalBind     string
	ServerIP      string
}

// buildS5SConfig 组装 :s5s 应用配置：鉴权拆分、出站绑定清单与上游代理链
// 解析（派生内核，结构化构造器与旧旗标解析共用）。
func buildS5SConfig(logWriter io.Writer, spec s5sSpec) (*AppS5SConfig, error) {
	config := &AppS5SConfig{
		Logger:        termout.NewLog(logWriter, "[:s5s] ", log.LstdFlags|log.Lmsgprefix),
		EnableConnect: spec.EnableConnect,
		EnableUDP:     spec.EnableUDP,
		EnableBind:    spec.EnableBind,
		EnableSocks5:  spec.EnableSocks5,
		EnableHTTP:    spec.EnableHTTP,
		ServerIP:      spec.ServerIP,
	}

	if spec.LocalBind != "" {
		parts := strings.Split(spec.LocalBind, ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			config.Localbind = append(config.Localbind, p)
		}
	}

	if spec.Upstream != "" {
		localAddr, err := resolveS5SFirstHopLocalAddr(config.Localbind)
		if err != nil {
			return nil, fmt.Errorf("invalid -local for -x first hop: %w", err)
		}
		config.UpstreamClient, err = socks5.ParseProxyChainURLWithLocalAddr(logWriter, spec.Upstream, localAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream proxy chain: %w", err)
		}
		config.UpstreamProxy = spec.Upstream
	}

	if spec.Auth != "" {
		authParts := strings.SplitN(spec.Auth, ":", 2)
		if len(authParts) != 2 {
			return nil, fmt.Errorf("invalid auth format for -auth: %s. Expected user:pass", spec.Auth)
		}
		config.Username = authParts[0]
		config.Password = authParts[1]
	}

	return config, nil
}

// resolveS5SFirstHopLocalAddr 取出站绑定清单的第一个地址作为上游链首跳的
// 本地源地址。
func resolveS5SFirstHopLocalAddr(localbind []string) (net.Addr, error) {
	for _, ip := range localbind {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		return net.ResolveTCPAddr("tcp", net.JoinHostPort(ip, "0"))
	}
	return nil, nil
}

// 一行注册：:s5s 的连接分发经注册表生效（预初始化归 NewSocks5ServerConfig
// 结构化所有）。
func init() {
	registerBuiltinApp(&BuiltinApp{
		Name: ":s5s",
		Spawn: func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats) {
			App_s5s_main_withconfig(pipeConn, nconn.KeyingMaterial, ncconfig.runAppConfig.(*AppS5SConfig), statsIn, statsOut)
		},
	})
}

// App_s5s_main_withconfig 是 :s5s 应用主体：按首字节分流协议（0x05 为
// SOCKS5，其余为 HTTP）。
// stats_in, stats_out是为了针对UDP代理时，对UDP的流量进行统计。因为参数1的conn已经纳入统计了
func App_s5s_main_withconfig(conn net.Conn, keyingMaterial [32]byte, config *AppS5SConfig, stats_in, stats_out *termout.ProgressStats) {
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(25 * time.Second))

	bufConn := netx.NewBufferedConn(conn)
	head, err := bufConn.Reader.Peek(1)
	if err != nil {
		config.Logger.Printf("Peek from %s error : %v", conn.RemoteAddr(), err)
		return
	} else if len(head) == 0 {
		return
	}

	// 判断协议并分流
	if head[0] == 0x05 {
		if !config.EnableSocks5 {
			config.Logger.Printf("Denied %s, SOCKS5 proxy is disabled.", conn.RemoteAddr())
			return
		}
		handleSocks5Proxy(bufConn, keyingMaterial, config, stats_in, stats_out)
	} else {
		if !config.EnableHTTP {
			config.Logger.Printf("Denied %s, HTTP proxy is disabled.", conn.RemoteAddr())
			return
		}
		handleHTTPProxy(bufConn, config)
	}
}
