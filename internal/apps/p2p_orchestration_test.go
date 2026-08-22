package apps

// 11 号票守护测试：P2P 编排模块的边界形状——
// 小选项结构进（P2PSessionOptions）、协商连接经宿主回调交付、
// 状态上报经 P2PStatusSink 回调（上报不再整包读取会话配置）。

import (
	"io"
	"log"
	"testing"
)

func TestRunP2PSessionPassiveWithLANRequiresKeepOpen(t *testing.T) {
	opts := &P2PSessionOptions{
		Logger:             log.New(io.Discard, "", 0),
		WithLANConcurrency: true,
		WaitRendezvous:     true,
		KeepOpen:           false,
	}
	if code := RunP2PSession(nil, opts); code != 1 {
		t.Fatalf("RunP2PSession passive without KeepOpen = %d, want 1", code)
	}
}

func TestNewP2PReportSinkEmptyURLReturnsNil(t *testing.T) {
	if got := newP2PReportSink("", log.New(io.Discard, "", 0)); got != nil {
		t.Fatal("empty report URL should yield a nil (discard) sink")
	}
}

func TestNewP2PSessionOptionsMapsHostConfig(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:    "A9f#K2m!Q7x@L4v$R8p%T6z",
		UDP:           true,
		RelayFallback: "socks5://127.0.0.1:1080",
		ReportURL:     "http://127.0.0.1/report",
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}

	opts := newP2PSessionOptions(config)
	if opts.SessionKey != config.p2pSessionKey || opts.Network != config.network {
		t.Fatalf("session identity not mapped: key=%q network=%q", opts.SessionKey, opts.Network)
	}
	if !opts.UDPTransport || !opts.KCPEnabled {
		t.Fatal("UDP/KCP transport flags not mapped")
	}
	if !opts.FallbackRelay || opts.RelayConfig == nil {
		t.Fatal("relay fallback flags not mapped")
	}
	if opts.StatusSink == nil {
		t.Fatal("status sink not wired from -p2p-report-url")
	}
	if opts.HandleConnection == nil || opts.SessionReady == nil || opts.ConnectionCount == nil {
		t.Fatal("host callbacks not wired")
	}
}

func TestNewP2PSessionOptionsMapsNoReportToNilSink(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey: "A9f#K2m!Q7x@L4v$R8p%T6z",
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if opts := newP2PSessionOptions(config); opts.StatusSink != nil {
		t.Fatal("session without -p2p-report-url should map to a nil sink")
	}
}

func TestNewP2PSessionOptionsSettlesMuxBinaryIOForPassivePaths(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		WithLANConcurrency: true,
		Wait:               true,
		KeepOpen:           true,
		MuxTunnel:          true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	config.ConsoleMode = true

	newP2PSessionOptions(config)
	if config.ConsoleMode {
		t.Fatal("mux passive session should settle binary IO before paths start")
	}
}
