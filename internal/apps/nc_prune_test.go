package apps

// 02 号裁剪票的行为守护：plain-nc CLI 面（直连/裸监听/扫描/-e 外部命令/
// :service/-daemon/-sendfile/-writefile）从 CLI 与内部调度中消失，
// 保留功能（P2P、SOCKS5、NAT 检测）的入口不受影响。

import (
	"io"
	"strings"
	"testing"
)

const pruneTestKey = "A9f#K2m!Q7x@L4v$R8p%T6z"

func TestPrunedPlainNCFlagsRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"scan -z", []string{"-z", "127.0.0.1", "80"}},
		{"sendfile -send", []string{"-send", "a.txt", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "80"}},
		{"writefile -write", []string{"-write", "a.txt", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "80"}},
		{"daemon -daemon", []string{"-daemon", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "80"}},
		{"remote call -call", []string{"-call", ":s5s", "-p2p", pruneTestKey}},
		{"remote dial -remote", []string{"-remote", "127.0.0.1:80"}},
		{"speedtest", []string{"-speedtest", "10s", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "80"}},
		{"builtin :nc flag", []string{":nc", "-l", "8080"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args)
			if err == nil {
				t.Fatal("AppNetcatConfigByArgs accepted a pruned flag")
			}
		})
	}
}

func TestDirectDialWithoutProxyRejected(t *testing.T) {
	_, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"127.0.0.1", "8080"})
	if err == nil {
		t.Fatal("plain direct dial was accepted")
	}
	if !strings.Contains(err.Error(), "direct") {
		t.Fatalf("error = %v, want direct-dial removal message", err)
	}
}

func TestPlainListenWithoutAppRejected(t *testing.T) {
	_, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"-l", "8080"})
	if err == nil {
		t.Fatal("plain listen was accepted")
	}
	if !strings.Contains(err.Error(), "listen") {
		t.Fatalf("error = %v, want plain-listen removal message", err)
	}

	t.Run("listen hosting builtin app still allowed", func(t *testing.T) {
		if _, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"-e", ":s5s", "-l", "8080"}); err != nil {
			t.Fatalf("listen with -e :s5s rejected: %v", err)
		}
	})

	t.Run("mux server listen still allowed", func(t *testing.T) {
		if _, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"-mux", "-l", "8080"}); err != nil {
			t.Fatalf("mux server listen rejected: %v", err)
		}
	})
}

func TestExternalCommandExecRejected(t *testing.T) {
	_, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"-e", "cat", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "80"})
	if err == nil {
		t.Fatal("external command execution via -e was accepted")
	}
	if !strings.Contains(err.Error(), "external") {
		t.Fatalf("error = %v, want external-command removal message", err)
	}
}

func TestServiceModeRejected(t *testing.T) {
	_, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{"-e", ":service", "-p2p", pruneTestKey})
	if err == nil {
		t.Fatal(":service mode was accepted")
	}
}

func TestPrunedBridgeAndPortRotateFlagsRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"kcp bridge -kcpbr", []string{"-kcpbr", "-p2p", pruneTestKey, "-socks5server"}},
		{"port rotate -port-rotate", []string{"-port-rotate", "-p2p", pruneTestKey, "-socks5server"}},
		{"builtin :pr flag", []string{"-:pr", "1080", "-p2p", pruneTestKey}},
		{"builtin :br flag", []string{"-:br", "1080", "-p2p", pruneTestKey}},
		{"-e :pr command", []string{"-e", ":pr 1080", "-p2p", pruneTestKey}},
		{"-e :br command", []string{"-e", ":br -u 127.0.0.1 1080", "-p2p", pruneTestKey}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args)
			if err == nil {
				t.Fatal("AppNetcatConfigByArgs accepted a pruned bridge/port-rotate flag")
			}
		})
	}
}

func TestRetainedKcpAndRelayFlagsStillAccepted(t *testing.T) {
	// -kcp（协商层 KCP 传输）与 -x/-x2（代理与中继回退）不在裁剪之列。
	tests := []struct {
		name string
		args []string
	}{
		{"kcp transport", []string{"-kcp", "-p2p", pruneTestKey}},
		{"relay fallback -x with -x2", []string{"-p2p", pruneTestKey, "-u", "-x", "socks5://127.0.0.1:1080", "-x2", "socks5://127.0.0.1:1081"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args); err != nil {
				t.Fatalf("retained flag rejected: %v", err)
			}
		})
	}
}

func TestPrunedFileShareFlagsRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"http server -httpserver", []string{"-httpserver", ".", "-p2p", pruneTestKey}},
		{"download -download", []string{"-download", ".", "-p2p", pruneTestKey}},
		{"http download module", []string{"-http-download", "dir", "http://127.0.0.1:1/x"}},
		{"http local -httplocal", []string{"-httplocal", "-p2p", pruneTestKey}},
		{"browser alias", []string{"-browser", "-p2p", pruneTestKey}},
		{"builtin :httpserver flag", []string{"-:httpserver", ".", "-p2p", pruneTestKey}},
		{"-e :httpserver command", []string{"-e", ":httpserver .", "-p2p", pruneTestKey}},
		{"mux httpclient command", []string{"-e", ":mux httpclient . /x", "-p2p", pruneTestKey}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args)
			if err == nil {
				t.Fatal("AppNetcatConfigByArgs accepted a pruned file-share flag")
			}
		})
	}
}

func TestRetainedSocks5TunnelFlagsStillAccepted(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"socks5 server tunnel", []string{"-p2p", pruneTestKey, "-socks5server"}},
		{"socks5 local entry", []string{"-p2p", pruneTestKey, "-socks5local"}},
		{"socks5 local entry with port", []string{"-p2p", pruneTestKey, "-socks5local-port", "1080"}},
		{"linkagent", []string{"-p2p", pruneTestKey, "-linkagent"}},
		{"link", []string{"-p2p", pruneTestKey, "-link", "1080;none"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args); err != nil {
				t.Fatalf("retained socks5 tunnel flag rejected: %v", err)
			}
		})
	}
}

func TestRetainedEntriesStillParse(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"p2p session", []string{"-p2p", pruneTestKey}},
		{"socks5 client via -x", []string{"-x", "socks5://127.0.0.1:1080", "example.invalid", "443"}},
		{"nat checker", []string{"-nat-checker"}},
		{"socks5 server via mux tunnel", []string{"-p2p", pruneTestKey, "-socks5server"}},
		{"socks5 local entry via -e :s5c", []string{"-e", ":s5c 127.0.0.1 1080", "-keep-open", "-l", "-local", "127.0.0.1:3080"}},
		{"socks5 server hosting via -e :s5s", []string{"-e", ":s5s -auth user:pass", "-keep-open", "-l", "1080"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := AppNetcatConfigByArgs(io.Discard, "gonc", tt.args); err != nil {
				t.Fatalf("retained entry rejected: %v", err)
			}
		})
	}
}
