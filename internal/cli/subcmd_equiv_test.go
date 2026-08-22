package cli_test

import (
	"io"
	"testing"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/cli"
)

// TestSocks5ServerSubcommandEquivalentToLegacy 双跑验证：
// `gonc socks5 server` 翻译后与旧 `-e ":s5s …" -k -l` 直接解析的配置等价。
// SOCKS5 行为本身由 01 号票特征化测试护航（内存管道对打）。
func TestSocks5ServerSubcommandEquivalentToLegacy(t *testing.T) {
	cases := []struct {
		name string
		new_ []string
		old  []string
	}{
		{"bare", []string{"1080"}, []string{"-e", ":s5s", "-k", "-l", "1080"}},
		{"auth udp", []string{"1080", "--auth", "user:pass123456", "--udp"},
			[]string{"-e", ":s5s -auth user:pass123456 -u", "-k", "-l", "1080"}},
		{"bind http", []string{"1080", "--bind", "--http"},
			[]string{"-e", ":s5s -b -http", "-k", "-l", "1080"}},
		{"upstream", []string{"1080", "--upstream", "socks5s://1.2.3.4:3080?psk=key1"},
			[]string{"-e", ":s5s -x socks5s://1.2.3.4:3080?psk=key1", "-k", "-l", "1080"}},
		{"outbound bind", []string{"1080", "--outbound-bind", "10.0.0.12,2001:db8::1"},
			[]string{"-e", ":s5s -local 10.0.0.12,2001:db8::1", "-k", "-l", "1080"}},
		{"server ip", []string{"1080", "--server-ip", "1.2.3.4"},
			[]string{"-e", ":s5s -server-ip 1.2.3.4", "-k", "-l", "1080"}},
		{"tls psk", []string{"1080", "--tls", "--psk", "Str0ngK3yA"},
			[]string{"-e", ":s5s", "-k", "-l", "1080", "-tls", "-psk", "Str0ngK3yA"}},
		{"kcp", []string{"1080", "--kcp"}, []string{"-e", ":s5s", "-k", "-l", "1080", "-kcp"}},
		{"acl", []string{"1080", "--acl", "../../acl-example.txt"},
			[]string{"-e", ":s5s", "-k", "-l", "1080", "-acl", "../../acl-example.txt"}},
		{"combo", []string{"1080", "--auth", "u:p123456789", "--udp", "--tls", "--psk", "Str0ngK3yA"},
			[]string{"-e", ":s5s -auth u:p123456789 -u", "-k", "-l", "1080", "-tls", "-psk", "Str0ngK3yA"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			translated, err := cli.Socks5ServerLegacyArgs(tc.new_)
			if err != nil {
				t.Fatalf("Socks5ServerLegacyArgs(%v): %v", tc.new_, err)
			}
			newConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
			if err != nil {
				t.Fatalf("new entry parse %v: %v", translated, err)
			}
			oldConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", tc.old)
			if err != nil {
				t.Fatalf("legacy entry parse %v: %v", tc.old, err)
			}
			assertConfigsEquivalent(t, newConfig, oldConfig)
		})
	}
}

// TestSocks5ClientSubcommandEquivalentToLegacy 双跑验证：
// `gonc socks5 client` 翻译后与旧 `-x <proxy> <host> <port>` 直接解析的配置等价。
func TestSocks5ClientSubcommandEquivalentToLegacy(t *testing.T) {
	cases := []struct {
		name string
		new_ []string
		old  []string
	}{
		{"plain url", []string{"--proxy", "socks5://1.2.3.4:1080", "example.com", "443"},
			[]string{"-x", "socks5://1.2.3.4:1080", "example.com", "443"}},
		{"authed", []string{"--proxy", "socks5://user:pass@1.2.3.4:1080", "example.com", "443"},
			[]string{"-x", "socks5://user:pass@1.2.3.4:1080", "example.com", "443"}},
		{"transport", []string{"--proxy", "socks5://1.2.3.4:1080", "--tls", "--psk", "Str0ngK3yA", "example.com", "443"},
			[]string{"-x", "socks5://1.2.3.4:1080", "-tls", "-psk", "Str0ngK3yA", "example.com", "443"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			translated, err := cli.Socks5ClientLegacyArgs(tc.new_)
			if err != nil {
				t.Fatalf("Socks5ClientLegacyArgs(%v): %v", tc.new_, err)
			}
			newConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
			if err != nil {
				t.Fatalf("new entry parse %v: %v", translated, err)
			}
			oldConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", tc.old)
			if err != nil {
				t.Fatalf("legacy entry parse %v: %v", tc.old, err)
			}
			assertConfigsEquivalent(t, newConfig, oldConfig)
		})
	}
}

// TestSocks5ServerAuthWithSpacesSurvivesLegacyQuoting 验证含空格/引号的
// --auth 值经引用后能完整穿过旧管线的命令行切分（misc.ParseCommandLine）。
func TestSocks5ServerAuthWithSpacesSurvivesLegacyQuoting(t *testing.T) {
	const user, pass = "alice", "pa ss\"wo\\rd"
	translated, err := cli.Socks5ServerLegacyArgs([]string{"1080", "--auth", user + ":" + pass})
	if err != nil {
		t.Fatalf("Socks5ServerLegacyArgs: %v", err)
	}
	config, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
	if err != nil {
		t.Fatalf("parse %v: %v", translated, err)
	}
	if got := derivedField(t, config, "app_s5s_Config", "Username"); got != user {
		t.Errorf("Username: got %v want %v", got, user)
	}
	if got := derivedField(t, config, "app_s5s_Config", "Password"); got != pass {
		t.Errorf("Password: got %v want %v", got, pass)
	}
}

// TestNatCheckSubcommandEquivalentToLegacy 双跑验证：
// `gonc nat-check` 翻译后与旧 `-nat-checker` 旗标直接解析的配置等价，
// 探测输出走同一 runNATChecker 路径。
func TestNatCheckSubcommandEquivalentToLegacy(t *testing.T) {
	cases := []struct {
		name string
		new_ []string
		old  []string
	}{
		{"bare", nil, []string{"-nat-checker"}},
		{"stun list", []string{"--stun", "a.example,b.example"},
			[]string{"-nat-checker", "-stunsrv", "a.example,b.example"}},
		{"udp ipv4", []string{"--udp", "--ipv4"}, []string{"-nat-checker", "-u", "-4"}},
		{"ipv6", []string{"--ipv6"}, []string{"-nat-checker", "-6"}},
		{"interface", []string{"--local", "192.168.1.5:0"},
			[]string{"-nat-checker", "-local", "192.168.1.5:0"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			translated, err := cli.NatCheckLegacyArgs(tc.new_)
			if err != nil {
				t.Fatalf("NatCheckLegacyArgs(%v): %v", tc.new_, err)
			}
			newConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
			if err != nil {
				t.Fatalf("new entry parse %v: %v", translated, err)
			}
			oldConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", tc.old)
			if err != nil {
				t.Fatalf("legacy entry parse %v: %v", tc.old, err)
			}
			assertConfigsEquivalent(t, newConfig, oldConfig)
			if len(newConfig.Args) != 0 {
				t.Errorf("nat-check should not take positional args, got %v", newConfig.Args)
			}
		})
	}
}
