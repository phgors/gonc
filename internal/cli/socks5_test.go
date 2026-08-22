package cli

import (
	"reflect"
	"testing"
)

func TestSocks5ServerLegacyArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"bare port", []string{"1080"}, []string{"-e", ":s5s", "-k", "-l", "1080"}},
		{"auth", []string{"1080", "--auth", "user:pass123"},
			[]string{"-e", ":s5s -auth user:pass123", "-k", "-l", "1080"}},
		{"udp associate", []string{"1080", "--udp"}, []string{"-e", ":s5s -u", "-k", "-l", "1080"}},
		{"bind", []string{"1080", "--bind"}, []string{"-e", ":s5s -b", "-k", "-l", "1080"}},
		{"http", []string{"1080", "--http"}, []string{"-e", ":s5s -http", "-k", "-l", "1080"}},
		{"upstream chain", []string{"1080", "--upstream", "socks5s://1.2.3.4:3080?psk=key1"},
			[]string{"-e", ":s5s -x socks5s://1.2.3.4:3080?psk=key1", "-k", "-l", "1080"}},
		{"outbound bind", []string{"1080", "--outbound-bind", "10.0.0.12,2001:db8::1"},
			[]string{"-e", ":s5s -local 10.0.0.12,2001:db8::1", "-k", "-l", "1080"}},
		{"server ip", []string{"1080", "--server-ip", "1.2.3.4"},
			[]string{"-e", ":s5s -server-ip 1.2.3.4", "-k", "-l", "1080"}},
		{"tls psk", []string{"1080", "--tls", "--psk", "Str0ngK3yA"},
			[]string{"-e", ":s5s", "-k", "-l", "-tls", "-psk", "Str0ngK3yA", "1080"}},
		{"kcp", []string{"1080", "--kcp"}, []string{"-e", ":s5s", "-k", "-l", "-kcp", "1080"}},
		{"acl", []string{"1080", "--acl", "acl.txt"}, []string{"-e", ":s5s", "-k", "-l", "-acl", "acl.txt", "1080"}},
		{"combo", []string{"1080", "--auth", "u:p123456", "--udp", "--tls", "--psk", "Str0ngK3yA"},
			[]string{"-e", ":s5s -auth u:p123456 -u", "-k", "-l", "-tls", "-psk", "Str0ngK3yA", "1080"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Socks5ServerLegacyArgs(tt.args)
			if err != nil {
				t.Fatalf("Socks5ServerLegacyArgs(%v): %v", tt.args, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Socks5ServerLegacyArgs(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}

func TestSocks5ServerLegacyArgsErrors(t *testing.T) {
	if _, err := Socks5ServerLegacyArgs(nil); err == nil {
		t.Fatal("missing listen port should error")
	}
	if _, err := Socks5ServerLegacyArgs([]string{"a", "b"}); err == nil {
		t.Fatal("two positional args should error")
	}
}

func TestSocks5ClientLegacyArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"url proxy", []string{"--proxy", "socks5://1.2.3.4:1080", "example.com", "443"},
			[]string{"-x", "socks5://1.2.3.4:1080", "example.com", "443"}},
		{"authed proxy", []string{"--proxy", "socks5://user:pass@1.2.3.4:1080", "example.com", "443"},
			[]string{"-x", "socks5://user:pass@1.2.3.4:1080", "example.com", "443"}},
		{"tls psk", []string{"--proxy", "socks5s://1.2.3.4:1080?psk=Str0ngK3yA", "example.com", "443"},
			[]string{"-x", "socks5s://1.2.3.4:1080?psk=Str0ngK3yA", "example.com", "443"}},
		{"with transport flags", []string{"--proxy", "socks5://1.2.3.4:1080", "--tls", "--psk", "Str0ngK3yA", "example.com", "443"},
			[]string{"-x", "socks5://1.2.3.4:1080", "-tls", "-psk", "Str0ngK3yA", "example.com", "443"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Socks5ClientLegacyArgs(tt.args)
			if err != nil {
				t.Fatalf("Socks5ClientLegacyArgs(%v): %v", tt.args, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Socks5ClientLegacyArgs(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}

func TestSocks5ClientLegacyArgsErrors(t *testing.T) {
	if _, err := Socks5ClientLegacyArgs([]string{"--proxy", "socks5://1.2.3.4:1080"}); err == nil {
		t.Fatal("missing target should error")
	}
	if _, err := Socks5ClientLegacyArgs([]string{"example.com", "443"}); err == nil {
		t.Fatal("missing --proxy should error")
	}
	if _, err := Socks5ClientLegacyArgs([]string{"--proxy", "socks5://1.2.3.4:1080", "a", "b", "c"}); err == nil {
		t.Fatal("too many positional args should error")
	}
}
