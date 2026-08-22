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
