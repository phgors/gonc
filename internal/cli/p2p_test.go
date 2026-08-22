package cli

import (
	"reflect"
	"testing"
)

// TestP2PLegacyArgsCore 验证 p2p 子命令参数到旧 flag 入口的翻译。
func TestP2PLegacyArgsCore(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"plain key", []string{"mykey"}, []string{"-p2p", "mykey"}},
		{"key from file", []string{"@psk.txt"}, []string{"-p2p", "@psk.txt"}},
		{"generate key", []string{"."}, []string{"-p2p", "."}},
		{"lan", []string{"k", "--lan"}, []string{"-p2p", "k", "-lan"}},
		{"lan passive", []string{"k", "--lan-passive"}, []string{"-p2p", "k", "-lan-passive"}},
		{"p2p with lan", []string{"k", "--p2p-with-lan"}, []string{"-p2p", "k", "-p2p-with-lan"}},
		{"mqtt wait", []string{"k", "--wait"}, []string{"-p2p", "k", "-mqtt-wait"}},
		{"mqtt hello", []string{"k", "--hello"}, []string{"-p2p", "k", "-mqtt-hello"}},
		{"linkagent", []string{"k", "--linkagent"}, []string{"-p2p", "k", "-linkagent"}},
		{"link tunnel port", []string{"k", "--link", "1080"}, []string{"-p2p", "k", "-link", "1080"}},
		{"link tunnel pair", []string{"k", "--link", "1080;1080"}, []string{"-p2p", "k", "-link", "1080;1080"}},
		{"kcp", []string{"k", "--kcp"}, []string{"-p2p", "k", "-kcp"}},
		{"udp", []string{"k", "--udp"}, []string{"-p2p", "k", "-u"}},
		{"tls explicit", []string{"k", "--tls"}, []string{"-p2p", "k", "-tls"}},
		{"shadow stream", []string{"k", "--ss"}, []string{"-p2p", "k", "-ss"}},
		{"plain transport", []string{"k", "--plain"}, []string{"-p2p", "k", "-plain"}},
		{"relay", []string{"k", "--relay", "socks5://1.2.3.4:1080"}, []string{"-p2p", "k", "-x", "socks5://1.2.3.4:1080"}},
		{"relay fallback", []string{"k", "--relay-fallback", "socks5://1.2.3.4:1080"}, []string{"-p2p", "k", "-x2", "socks5://1.2.3.4:1080"}},
		{"stun list", []string{"k", "--stun", "a,b"}, []string{"-p2p", "k", "-stunsrv", "a,b"}},
		{"stun default omitted", []string{"k"}, []string{"-p2p", "k"}},
		{"broker list", []string{"k", "--broker", "m1,m2"}, []string{"-p2p", "k", "-mqttsrv", "m1,m2"}},
		{"report url", []string{"k", "--report-url", "https://x/api"}, []string{"-p2p", "k", "-p2p-report-url", "https://x/api"}},
		{"acl", []string{"k", "--acl", "acl.txt"}, []string{"-p2p", "k", "-acl", "acl.txt"}},
		{"qr", []string{"k", "--qr"}, []string{"-p2p", "k", "-qr"}},
		{"progress", []string{"k", "--progress"}, []string{"-p2p", "k", "-P"}},
		{"quiet", []string{"k", "--quiet"}, []string{"-p2p", "k", "-v=false"}},
		{"ipv4", []string{"k", "--ipv4"}, []string{"-p2p", "k", "-4"}},
		{"ipv6", []string{"k", "--ipv6"}, []string{"-p2p", "k", "-6"}},
		{"local bind", []string{"k", "--local", "192.168.1.5:0"}, []string{"-p2p", "k", "-local", "192.168.1.5:0"}},
		{"combo", []string{"k", "--lan", "--kcp", "--wait"},
			[]string{"-p2p", "k", "-mqtt-wait", "-lan", "-kcp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := P2PLegacyArgs(tt.args)
			if err != nil {
				t.Fatalf("P2PLegacyArgs(%v): %v", tt.args, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("P2PLegacyArgs(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}

func TestP2PLegacyArgsErrors(t *testing.T) {
	if _, err := P2PLegacyArgs(nil); err == nil {
		t.Fatal("missing session key should error")
	}
	if _, err := P2PLegacyArgs([]string{"a", "b"}); err == nil {
		t.Fatal("two positional args should error")
	}
	if _, err := P2PLegacyArgs([]string{"k", "--no-such-flag"}); err == nil {
		t.Fatal("unknown flag should error")
	}
}
