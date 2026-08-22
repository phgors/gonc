package apps

// 依赖 termout/AppNetcatConfig 的代理配置组装胶水：经典串与 flag 风格的
// -x 代理参数解析、以及从 AppNetcatConfig 取代理客户端。上游是
// constructors.go/nc.go 的 CLI 组装点；下游是 pkg/socks5 的
// socks5.ProxyClientConfig/socks5.NewProxyClient；不变量：仅做解析与组装，不做协议。

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	"github.com/threatexpert/gonc/v4/internal/termout"
	"github.com/threatexpert/gonc/v4/pkg/secure"
	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

// ProxyClientConfigByCommandline 解析经典串形态的代理配置
// （"-tls -psk key host:port"），proxyProt 覆盖协议、auth 覆盖鉴权。
func ProxyClientConfigByCommandline(logWriter io.Writer, proxyProt, auth, commandline string) (*socks5.ProxyClientConfig, error) {
	args, err := parseCommandLine(commandline)
	if err != nil {
		return nil, fmt.Errorf("parse command line failed: %v", err)
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("empty proxy args")
	}

	config, err := ProxyClientConfigByArgs(logWriter, args)
	if err != nil {
		return nil, err
	}

	switch proxyProt {
	case "", "5", "socks5":
		config.Prot = "socks5"
	case "connect", "http":
		config.Prot = "http"
	default:
		return nil, fmt.Errorf("invalid proxy protocol: %s", proxyProt)
	}

	if auth != "" {
		authParts := strings.SplitN(auth, ":", 2)
		if len(authParts) != 2 {
			return nil, fmt.Errorf("invalid auth format: expected user:pass")
		}
		config.User, config.Pass = authParts[0], authParts[1]
	}

	return config, nil
}

// ProxyClientConfigByArgs 解析 flag 风格的经典参数串为代理配置。
func ProxyClientConfigByArgs(logWriter io.Writer, args []string) (*socks5.ProxyClientConfig, error) {
	config := &socks5.ProxyClientConfig{
		Logger:  termout.NewLog(logWriter, "[:x] ", log.LstdFlags|log.Lmsgprefix),
		Network: "tcp", // 默认值
	}

	// 创建一个自定义的 FlagSet，而不是使用全局的 flag.CommandLine
	// 设置 ContinueOnError 允许我们捕获错误而不是直接退出
	fs := flag.NewFlagSet("socks5.ProxyClientConfig", flag.ContinueOnError)
	fs.SetOutput(logWriter)

	fs.BoolVar(&config.TlsEnabled, "tls", false, "Enable TLS encryption")
	var is4, is6 bool
	fs.BoolVar(&is4, "4", false, "Use IPv4 (default is tcp)")
	fs.BoolVar(&is6, "6", false, "Use IPv6")
	var isUdp bool
	fs.BoolVar(&isUdp, "u", false, "UDP socket")
	fs.BoolVar(&config.KcpWithUDP, "kcp", false, "KCP over udp")

	fs.StringVar(&config.PresharedKey, "psk", "", "Pre-shared key for deriving TLS certificate identity (anti-MITM); also key for TCP/KCP encryption")

	fs.Usage = func() {
		Proxy_usage_flagSet(fs) // 传递 fs，以便它能打印出定义好的标志
	}

	// 解析传入的 args 切片
	// 注意：我们假设 args 已经不包含程序名 (os.Args[0])，所以直接传入
	err := fs.Parse(args)
	if err != nil {
		return nil, err // 解析错误直接返回
	}

	if config.KcpWithUDP {
		isUdp = true
	}

	// 处理网络类型
	if isUdp {
		config.Network = "udp"
	}

	if is4 {
		config.Network += "4"
	} else if is6 {
		config.Network += "6"
	}

	if strings.HasPrefix(config.PresharedKey, "@") {
		config.PresharedKey, err = secure.ReadPSKFile(config.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("failed to read psk file: %v", err)
		}
	}

	// 获取所有非标志参数（即位置参数）
	positionalArgs := fs.Args()

	if len(positionalArgs) == 1 {
		if !strings.Contains(positionalArgs[0], ":") {
			return nil, fmt.Errorf("expect host:port, got %s", positionalArgs[0])
		}
		config.ServerHost, config.ServerPort, err = net.SplitHostPort(positionalArgs[0])
		if err != nil {
			return nil, fmt.Errorf("parse host:port failed: %v", err)
		}
	} else if len(positionalArgs) == 2 {
		config.ServerHost = positionalArgs[0]
		config.ServerPort = positionalArgs[1]
	} else {
		return nil, fmt.Errorf("expect host and port, got %d arg", len(positionalArgs))
	}

	// 若启用 TLS 或 PSK，加载证书
	if config.TlsEnabled {
		var err error
		config.Cert, err = secure.GenerateECDSACertificate(config.ServerHost, config.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("error generating EC certificate: %v", err)
		}
	}

	return config, nil
}

// Proxy_usage_flagSet 打印 -x 的用法说明。
func Proxy_usage_flagSet(fs *flag.FlagSet) {
	fmt.Fprintln(fs.Output(), "-x Usage:")
	fmt.Fprintln(fs.Output(), "  Classic: [options] <host:port>")
	fmt.Fprintln(fs.Output(), "  Or:      [options]  <host> <port>")
	fmt.Fprintln(fs.Output(), "  URL:     <scheme>://[user:pass@]host:port[?psk=key]")
	fmt.Fprintln(fs.Output(), "  Chain:   <url1>,<url2>[,<url3>...]")
	fmt.Fprintln(fs.Output(), "\nClassic options:")
	fs.PrintDefaults()
	fmt.Fprintln(fs.Output(), "\nURL schemes: socks5, socks5s (socks5+tls), http (connect), https (connect+tls)")
	fmt.Fprintln(fs.Output(), "\nExamples:")
	fmt.Fprintln(fs.Output(), "  -x \"-tls -psk randomString <host:port>\"")
	fmt.Fprintln(fs.Output(), "  -x socks5://user:pass@1.1.1.1:1080")
	fmt.Fprintln(fs.Output(), "  -x socks5s://1.1.1.1:1080?psk=mykey")
	fmt.Fprintln(fs.Output(), "  -x \"socks5://1.1.1.1:1080,https://2.2.2.2:8080\"")
}

// getProxyClient 获取代理客户端：优先使用预构建的链式代理，否则从 Config 构建
func getProxyClient(ncconfig *AppNetcatConfig) (*socks5.ProxyClient, error) {
	if ncconfig.arg_proxyc_Client != nil {
		return ncconfig.arg_proxyc_Client, nil
	}
	return socks5.NewProxyClient(ncconfig.arg_proxyc_Config)
}

// hasProxyConfig 检查是否配置了代理（包括单跳和链式）
func hasProxyConfig(ncconfig *AppNetcatConfig) bool {
	return ncconfig.arg_proxyc_Config != nil || ncconfig.arg_proxyc_Client != nil
}
