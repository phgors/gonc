package apps

// 结构化构造器的派生逻辑表驱动测试：派生从旗标解析暗处搬到构造器明处，
// 每条决策（网络推导、清单解析、冲突裁决、keep-open/日志形态）都有表行。

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

func TestNewNatCheckConfigDerivations(t *testing.T) {
	defaultStun := stunSet(easyp2p.DefaultSessionSettings().STUNServers)
	tests := []struct {
		name  string
		opts  NatCheckOptions
		check func(t *testing.T, c *AppNetcatConfig)
	}{
		{
			name: "bare defaults probe tcp",
			opts: NatCheckOptions{},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "tcp" {
					t.Fatalf("network = %q, want tcp", c.network)
				}
				if !reflect.DeepEqual(stunSet(c.stunServers), defaultStun) {
					t.Fatalf("stun list = %v, want library defaults", c.stunServers)
				}
				if !c.natchecker || !reflect.DeepEqual(c.featureModulesRun, []string{"nat-checker"}) {
					t.Fatalf("feature modules = %v", c.featureModulesRun)
				}
				if c.keepOpen {
					t.Fatal("probe session must not derive keep-open")
				}
			},
		},
		{
			name: "udp ipv4",
			opts: NatCheckOptions{UDP: true, IPv4: true},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "udp4" {
					t.Fatalf("network = %q, want udp4", c.network)
				}
				if !c.udpProtocol || !c.useIPv4 {
					t.Fatal("udp/ipv4 inputs not mapped")
				}
			},
		},
		{
			name: "ipv6",
			opts: NatCheckOptions{IPv6: true},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "tcp6" {
					t.Fatalf("network = %q, want tcp6", c.network)
				}
			},
		},
		{
			name: "explicit stun list",
			opts: NatCheckOptions{STUNServers: "stun.a.example, stun.b.example"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				want := map[string]bool{"stun.a.example": true, "stun.b.example": true}
				if !reflect.DeepEqual(stunSet(c.stunServers), want) {
					t.Fatalf("stun list = %v, want %v", c.stunServers, want)
				}
			},
		},
		{
			name: "empty stun falls back to library defaults",
			opts: NatCheckOptions{STUNServers: ""},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if !reflect.DeepEqual(stunSet(c.stunServers), defaultStun) {
					t.Fatalf("stun list = %v, want library defaults", c.stunServers)
				}
			},
		},
		{
			name: "stun list from file",
			opts: func() NatCheckOptions {
				file := filepath.Join(t.TempDir(), "stunsrv.txt")
				os.WriteFile(file, []byte("stun.a.example\r\nstun.b.example\n"), 0644)
				return NatCheckOptions{STUNServers: "@" + file}
			}(),
			check: func(t *testing.T, c *AppNetcatConfig) {
				want := map[string]bool{"stun.a.example": true, "stun.b.example": true}
				if !reflect.DeepEqual(stunSet(c.stunServers), want) {
					t.Fatalf("stun list = %v, want %v", c.stunServers, want)
				}
			},
		},
		{
			name: "local bind splits ip",
			opts: NatCheckOptions{LocalBind: "192.168.1.5:0"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.localbindIP != "192.168.1.5" {
					t.Fatalf("localbindIP = %q, want 192.168.1.5", c.localbindIP)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := NewNatCheckConfig(io.Discard, tt.opts)
			if err != nil {
				t.Fatalf("NewNatCheckConfig: %v", err)
			}
			tt.check(t, config)
		})
	}
}

func TestNewNatCheckConfigRejectsConflicts(t *testing.T) {
	if _, err := NewNatCheckConfig(io.Discard, NatCheckOptions{IPv4: true, IPv6: true}); err == nil {
		t.Fatal("ipv4 and ipv6 together should conflict")
	}
}

func TestNewNatCheckConfigErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	tests := []struct {
		name string
		opts NatCheckOptions
	}{
		{"stun file missing", NatCheckOptions{STUNServers: "@" + missing}},
		{"invalid local bind", NatCheckOptions{LocalBind: "no-port-here"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewNatCheckConfig(io.Discard, tt.opts); err == nil {
				t.Fatal("constructor accepted invalid input")
			}
		})
	}
}

// TestNewNatCheckConfigCarriesSettingsInContext STUN 清单经会话设置随 ctx
// 下发——探测运行期从 ctx 读取设置，不回读配置字段。
func TestNewNatCheckConfigCarriesSettingsInContext(t *testing.T) {
	config, err := NewNatCheckConfig(io.Discard, NatCheckOptions{STUNServers: "stun.a.example"})
	if err != nil {
		t.Fatalf("NewNatCheckConfig: %v", err)
	}
	settings := easyp2p.SessionSettingsFromContext(config.ctx)
	if !reflect.DeepEqual(stunSet(settings.STUNServers), map[string]bool{"stun.a.example": true}) {
		t.Fatalf("settings STUN list = %v, want [stun.a.example]", settings.STUNServers)
	}
}

func TestNewSocks5ServerConfigDerivations(t *testing.T) {
	tests := []struct {
		name  string
		opts  Socks5ServerOptions
		check func(t *testing.T, c *AppNetcatConfig)
	}{
		{
			name: "bare listener keeps open on tcp",
			opts: Socks5ServerOptions{Port: "1080"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if !c.listenMode || !c.keepOpen {
					t.Fatal("server session must listen and keep open")
				}
				if c.network != "tcp" || c.host != "" || c.port != "1080" {
					t.Fatalf("endpoint = %s/%s:%s, want tcp/:1080", c.network, c.host, c.port)
				}
				if c.runApp == nil || c.runApp.Name != ":s5s" {
					t.Fatalf("runApp = %v, want :s5s seat", c.runApp)
				}
				if !c.verboseWithTime {
					t.Fatal("keep-open session should settle timestamped logging")
				}
				if c.tlsSNI != "localhost" {
					t.Fatalf("tlsSNI = %q, want localhost", c.tlsSNI)
				}
				if c.connConfig.IsClient {
					t.Fatal("listener must negotiate as server")
				}
			},
		},
		{
			name: "auth splits credentials",
			opts: Socks5ServerOptions{Port: "1080", Auth: "alice:s3cret"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				cfg := c.runAppConfig.(*AppS5SConfig)
				if cfg.Username != "alice" || cfg.Password != "s3cret" {
					t.Fatalf("credentials = %s:%s", cfg.Username, cfg.Password)
				}
			},
		},
		{
			name: "auth with spaces survives structuring",
			opts: Socks5ServerOptions{Port: "1080", Auth: "alice:pa ss\"wo\\rd"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				cfg := c.runAppConfig.(*AppS5SConfig)
				if cfg.Password != `pa ss"wo\rd` {
					t.Fatalf("password = %q, want verbatim spaces/quotes", cfg.Password)
				}
			},
		},
		{
			name: "service toggles map to app config",
			opts: Socks5ServerOptions{Port: "1080", EnableUDP: true, EnableBind: true, EnableHTTP: true, ServerIP: "1.2.3.4"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				cfg := c.runAppConfig.(*AppS5SConfig)
				if !cfg.EnableUDP || !cfg.EnableBind || !cfg.EnableHTTP || !cfg.EnableConnect || !cfg.EnableSocks5 {
					t.Fatalf("service toggles = %+v", cfg)
				}
				if cfg.ServerIP != "1.2.3.4" {
					t.Fatalf("server IP = %q", cfg.ServerIP)
				}
			},
		},
		{
			name: "outbound bind list splits",
			opts: Socks5ServerOptions{Port: "1080", OutboundBind: "10.0.0.12, 2001:db8::1"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				cfg := c.runAppConfig.(*AppS5SConfig)
				want := []string{"10.0.0.12", "2001:db8::1"}
				if !reflect.DeepEqual(cfg.Localbind, want) {
					t.Fatalf("localbind = %v, want %v", cfg.Localbind, want)
				}
			},
		},
		{
			name: "upstream chain parses into client",
			opts: Socks5ServerOptions{Port: "1080", Upstream: "socks5://127.0.0.1:3080"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				cfg := c.runAppConfig.(*AppS5SConfig)
				if cfg.UpstreamClient == nil {
					t.Fatal("upstream chain client not built")
				}
			},
		},
		{
			name: "tls psk derives server-side negotiation",
			opts: Socks5ServerOptions{Port: "1080", TLS: true, PSK: "Str0ngK3yA"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if !c.tlsServerMode && !c.tlsEnabled {
					t.Fatal("TLS listener should negotiate as server")
				}
				if c.connConfig.SecureLayer != "tls" || c.connConfig.KeyType != "PSK" || c.connConfig.Key != "Str0ngK3yA" {
					t.Fatalf("negotiation = %s/%s, want tls/PSK", c.connConfig.SecureLayer, c.connConfig.KeyType)
				}
			},
		},
		{
			name: "kcp listener derives udp network",
			opts: Socks5ServerOptions{Port: "1080", KCP: true},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "udp" {
					t.Fatalf("network = %q, want udp", c.network)
				}
				if !c.connConfig.KcpWithUDP {
					t.Fatal("kcp listener should negotiate KCP over UDP")
				}
			},
		},
		{
			name: "acl loads into access control",
			opts: Socks5ServerOptions{Port: "1080", ACLFile: "../../acl-example.txt"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.accessControl == nil {
					t.Fatal("ACL file not loaded")
				}
				if c.runAppConfig.(*AppS5SConfig).AccessCtrl == nil {
					t.Fatal(":s5s app did not receive the loaded ACL")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := NewSocks5ServerConfig(io.Discard, tt.opts)
			if err != nil {
				t.Fatalf("NewSocks5ServerConfig: %v", err)
			}
			tt.check(t, config)
		})
	}
}

func TestNewSocks5ServerConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		opts Socks5ServerOptions
	}{
		{"missing port", Socks5ServerOptions{}},
		{"bad auth format", Socks5ServerOptions{Port: "1080", Auth: "nocolon"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewSocks5ServerConfig(io.Discard, tt.opts); err == nil {
				t.Fatal("constructor accepted invalid input")
			}
		})
	}
}

func TestNewSocks5ClientConfigDerivations(t *testing.T) {
	tests := []struct {
		name  string
		opts  Socks5ClientOptions
		check func(t *testing.T, c *AppNetcatConfig)
	}{
		{
			name: "plain url dial",
			opts: Socks5ClientOptions{Proxy: "socks5://1.2.3.4:1080", TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "tcp" || c.host != "example.com" || c.port != "443" {
					t.Fatalf("endpoint = %s/%s:%s", c.network, c.host, c.port)
				}
				if c.arg_proxyc_Config == nil || c.arg_proxyc_Config.Prot != "socks5" {
					t.Fatal("proxy URL not parsed into client config")
				}
				if !c.connConfig.IsClient {
					t.Fatal("client session must negotiate as client")
				}
				if c.tlsSNI != "example.com" {
					t.Fatalf("tlsSNI = %q, want target host", c.tlsSNI)
				}
			},
		},
		{
			name: "authed url credentials",
			opts: Socks5ClientOptions{Proxy: "socks5://user:pass@1.2.3.4:1080", TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.arg_proxyc_Config.User != "user" || c.arg_proxyc_Config.Pass != "pass" {
					t.Fatalf("credentials = %s:%s", c.arg_proxyc_Config.User, c.arg_proxyc_Config.Pass)
				}
			},
		},
		{
			name: "socks5s url enables tls transport",
			opts: Socks5ClientOptions{Proxy: "socks5s://1.2.3.4:1080?psk=Str0ngK3yA", TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if !c.arg_proxyc_Config.TlsEnabled || c.arg_proxyc_Config.PresharedKey != "Str0ngK3yA" {
					t.Fatal("socks5s:// URL did not derive TLS+PSK transport")
				}
			},
		},
		{
			name: "session transport flags ride on top",
			opts: Socks5ClientOptions{Proxy: "socks5://1.2.3.4:1080", TLS: true, PSK: "Str0ngK3yA", TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.connConfig.SecureLayer != "tls" || c.connConfig.Key != "Str0ngK3yA" {
					t.Fatalf("session negotiation = %s/%s, want tls with PSK", c.connConfig.SecureLayer, c.connConfig.Key)
				}
			},
		},
		{
			name: "kcp derives udp network",
			opts: Socks5ClientOptions{Proxy: "socks5://1.2.3.4:1080", KCP: true, TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.network != "udp" {
					t.Fatalf("network = %q, want udp", c.network)
				}
			},
		},
		{
			name: "proxy chain builds chained client",
			opts: Socks5ClientOptions{Proxy: "socks5://1.1.1.1:1080,https://2.2.2.2:8080", TargetHost: "example.com", TargetPort: "443"},
			check: func(t *testing.T, c *AppNetcatConfig) {
				if c.arg_proxyc_Client == nil {
					t.Fatal("chain URL did not build a chained client")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config, err := NewSocks5ClientConfig(io.Discard, tt.opts)
			if err != nil {
				t.Fatalf("NewSocks5ClientConfig: %v", err)
			}
			tt.check(t, config)
		})
	}
}

func TestNewSocks5ClientConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		opts Socks5ClientOptions
	}{
		{"missing proxy", Socks5ClientOptions{TargetHost: "example.com", TargetPort: "443"}},
		{"missing target", Socks5ClientOptions{Proxy: "socks5://1.2.3.4:1080"}},
		{"bad proxy url", Socks5ClientOptions{Proxy: "ftp://1.2.3.4:1080", TargetHost: "example.com", TargetPort: "443"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewSocks5ClientConfig(io.Discard, tt.opts); err == nil {
				t.Fatal("constructor accepted invalid input")
			}
		})
	}
}
