package apps

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// 构造器以错误返回而非进程退出表达失败（延续 02 号票的守护语义）。
func TestConstructorsReturnErrorsInsteadOfExiting(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	strongKey := "A9f#K2m!Q7x@L4v$R8p%T6z"
	tests := []struct {
		name    string
		build   func() (*AppNetcatConfig, error)
		wantErr string
	}{
		{
			name: "PSK file",
			build: func() (*AppNetcatConfig, error) {
				return NewSocks5ServerConfig(io.Discard, Socks5ServerOptions{Port: "1080", PSK: "@" + missing})
			},
			wantErr: "PSK file",
		},
		{
			name: "STUN file",
			build: func() (*AppNetcatConfig, error) {
				return NewP2PConfig(io.Discard, P2POptions{SessionKey: strongKey, STUNServers: strPtr("@" + missing)})
			},
			wantErr: "stun server file",
		},
		{
			name: "session key file",
			build: func() (*AppNetcatConfig, error) {
				return NewP2PConfig(io.Discard, P2POptions{SessionKey: "@" + missing})
			},
			wantErr: "PSK file",
		},
		{
			name: "link config",
			build: func() (*AppNetcatConfig, error) {
				return NewP2PConfig(io.Discard, P2POptions{SessionKey: strongKey, Link: "a;b;c"})
			},
			wantErr: "link",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.build()
			if err == nil {
				t.Fatal("constructor returned nil error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantErr)
			}
		})
	}
}
