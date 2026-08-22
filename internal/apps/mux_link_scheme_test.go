package apps

// 03 号裁剪票的链路配置收窄守护：
// 链路隧道只剩本地 SOCKS5 监听形态（s5:// 与端口），
// x:// 透明代理（魔法IP）与 f:// 端口转发随整族删除。

import (
	"io"
	"strings"
	"testing"
)

func TestLinkConfigTransparentAndForwardSchemesRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"x:// transparent proxy", []string{"link", "x://0.0.0.0:1080?tproxy=1;none"}},
		{"x:// plain form", []string{"link", "x://127.0.0.1:1080;none"}},
		{"f:// forward", []string{"link", "f://0.0.0.0:1080?to=127.0.0.1:80;none"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := AppMuxConfigByArgs(io.Discard, tt.args)
			if err == nil {
				t.Fatal("AppMuxConfigByArgs accepted a pruned link scheme")
			}
		})
	}
}

func TestLinkConfigS5FormsAccepted(t *testing.T) {
	t.Run("explicit s5://", func(t *testing.T) {
		cfg, err := AppMuxConfigByArgs(io.Discard, []string{"link", "s5://127.0.0.1:1080;none"})
		if err != nil {
			t.Fatalf("s5:// link config rejected: %v", err)
		}
		if cfg.LinkLocalConf != "s5://127.0.0.1:1080" {
			t.Fatalf("LinkLocalConf = %q, want s5://127.0.0.1:1080", cfg.LinkLocalConf)
		}
	})

	t.Run("port-only implies s5 listener", func(t *testing.T) {
		cfg, err := AppMuxConfigByArgs(io.Discard, []string{"link", "1080;none"})
		if err != nil {
			t.Fatalf("port-only link config rejected: %v", err)
		}
		if !strings.HasPrefix(cfg.LinkLocalConf, "s5://") {
			t.Fatalf("LinkLocalConf = %q, want s5:// prefix", cfg.LinkLocalConf)
		}
		if !strings.HasSuffix(cfg.LinkLocalConf, ":1080") {
			t.Fatalf("LinkLocalConf = %q, want port 1080", cfg.LinkLocalConf)
		}
	})
}
