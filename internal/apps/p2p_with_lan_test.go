package apps

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

func TestSocks5ServerDoesNotEnableP2PWithLANMode(t *testing.T) {
	// linkagent（链路隧道常驻端）不隐含并发竞速。
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey: "A9f#K2m!Q7x@L4v$R8p%T6z",
		LinkAgent:  true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if config.p2pWithLanMode {
		t.Fatal("P2P SOCKS5 service enabled p2pWithLanMode without an explicit option")
	}
	if !config.useMQTTWait {
		t.Fatal("P2P SOCKS5 service did not retain MQTT wait mode")
	}
}

func TestSocks5ServerEnablesP2PWithLANModeWhenExplicit(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		LinkAgent:          true,
		WithLANConcurrency: true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTWait || !config.keepOpen {
		t.Fatal("explicit -p2p-with-lan did not retain the SOCKS5 service's passive mode")
	}
}

func TestLANPassiveFlagSelectsLANOnlyMode(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey: "A9f#K2m!Q7x@L4v$R8p%T6z",
		LANPassive: true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if !config.useLAN || !config.useLANPassive {
		t.Fatal("-lan-passive did not select passive LAN-only mode")
	}
	if config.p2pWithLanMode || config.useMQTTWait || config.keepOpen {
		t.Fatal("-lan-passive unexpectedly enabled concurrent P2P or passive service settings")
	}
	if config.network != "tcp4" {
		t.Fatalf("network = %q, want tcp4 for LAN-only mode", config.network)
	}
}

func TestP2PWithLANDoesNotForcePassiveMode(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		WithLANConcurrency: true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if !config.p2pWithLanMode {
		t.Fatal("-p2p-with-lan did not enable concurrent discovery")
	}
	if config.useMQTTWait || config.keepOpen || config.useLAN || config.useLANPassive {
		t.Fatal("-p2p-with-lan unexpectedly selected a role or LAN-only mode")
	}
}

func TestP2PWithLANUsesActiveApplicationRole(t *testing.T) {
	// link（本地 SOCKS5 入口）是主动应用形态：hello 会合 + keep-open。
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		WithLANConcurrency: true,
		Link:               "1080",
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTHello || config.useMQTTWait || !config.keepOpen {
		t.Fatal("active application settings did not determine active P2P with LAN mode")
	}
}

func TestEmbeddedActiveP2PWithLAN(t *testing.T) {
	// 库内调用方（不经 CLI）以选项表达主动并发竞速。
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		Link:               "1080",
		WithLANConcurrency: true,
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTHello || config.useMQTTWait || !config.keepOpen {
		t.Fatal("embedded receive options did not enable active P2P with LAN mode")
	}
}

func TestP2PWithLANPassiveCLIRequiresKeepOpen(t *testing.T) {
	_, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:         "A9f#K2m!Q7x@L4v$R8p%T6z",
		WithLANConcurrency: true,
		Wait:               true,
	})
	if err == nil {
		t.Fatal("passive -p2p-with-lan without -keep-open was accepted")
	}
}

func TestDeriveLANPathOptions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	base := &P2PSessionOptions{
		Ctx:                context.Background(),
		LogWriter:          io.Discard,
		Logger:             log.New(io.Discard, "", 0),
		Network:            "any",
		WaitRendezvous:     true,
		SendHello:          true,
		UseLAN:             true,
		LANPassive:         true,
		WithLANConcurrency: true,
		StatusSink:         func(sessionID, status, network, mode, peer string) {},
		UDPTransport:       false,
	}

	lanOpts := deriveLanPathOptions(ctx, base, true)
	if lanOpts.Ctx != ctx {
		t.Fatal("LAN path did not receive the mode context")
	}
	if lanOpts.WaitRendezvous || lanOpts.SendHello {
		t.Fatal("LAN path still depends on MQTT signaling")
	}
	if !lanOpts.UseLAN || !lanOpts.LANPassive {
		t.Fatal("LAN path is not in passive LAN mode")
	}
	if lanOpts.Network != "tcp4" {
		t.Fatalf("LAN network = %q, want tcp4", lanOpts.Network)
	}
	if lanOpts.StatusSink != nil {
		t.Fatal("LAN path kept path-level status reporting")
	}
	if !base.WithLANConcurrency || !base.UseLAN || base.Network != "any" {
		t.Fatal("building path options mutated the original options")
	}

	activeLanOpts := deriveLanPathOptions(ctx, base, false)
	if activeLanOpts.LANPassive {
		t.Fatal("active derivation did not clear passive mode")
	}

	base.UDPTransport = true
	if got := deriveLanPathOptions(ctx, base, true).Network; got != "udp4" {
		t.Fatalf("LAN network = %q, want udp4", got)
	}
}

func TestDerivePublicPathOptions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	base := &P2PSessionOptions{
		Ctx:                context.Background(),
		LogWriter:          io.Discard,
		Logger:             log.New(io.Discard, "", 0),
		Network:            "any",
		SendHello:          true,
		UseLAN:             true,
		LANPassive:         true,
		WithLANConcurrency: true,
		StatusSink:         func(sessionID, status, network, mode, peer string) {},
	}

	publicOpts := derivePublicPathOptions(ctx, base)
	if publicOpts.Ctx != ctx {
		t.Fatal("public path did not receive the mode context")
	}
	if !publicOpts.SendHello {
		t.Fatal("public path did not retain MQTT hello")
	}
	if publicOpts.UseLAN || publicOpts.LANPassive {
		t.Fatal("public path retained LAN mode")
	}
	if publicOpts.StatusSink == nil {
		t.Fatal("public path unexpectedly disabled status reporting")
	}
	if !base.WithLANConcurrency || !base.UseLAN || !base.LANPassive || base.Network != "any" {
		t.Fatal("building public path options mutated the original options")
	}
}

// 竞速监督（首条验证连接胜、迟来败者关闭、带因取消、父取消停止）的库级行为
// 见 internal/easyp2p/p2p_race_test.go；此处只保留调用方侧的错误上报映射。

func TestReportP2PPathError(t *testing.T) {
	reports := make(chan P2PStatusReport, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var report P2PStatusReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reports <- report
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	t.Run("suppresses superseded candidate", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(&easyp2p.CandidateSupersededError{Winner: "lan"})
		logger := log.New(io.Discard, "", 0)
		opts := &P2PSessionOptions{
			Ctx:        ctx,
			StatusSink: newP2PReportSink(server.URL, logger),
			Logger:     logger,
		}

		got := reportP2PDialError(opts, ctx, "superseded-session", context.Canceled)
		if !errors.Is(got, easyp2p.ErrCandidateSuperseded) {
			t.Fatalf("error = %v, want ErrCandidateSuperseded", got)
		}
		select {
		case report := <-reports:
			t.Fatalf("superseded candidate emitted report: %+v", report)
		default:
		}
	})

	t.Run("reports ordinary failure", func(t *testing.T) {
		logger := log.New(io.Discard, "", 0)
		opts := &P2PSessionOptions{
			Ctx:        context.Background(),
			StatusSink: newP2PReportSink(server.URL, logger),
			Logger:     logger,
			Network:    "tcp",
		}
		ordinaryErr := errors.New("mqtt timeout")

		got := reportP2PDialError(opts, opts.Ctx, "ordinary-session", ordinaryErr)
		if !errors.Is(got, ordinaryErr) {
			t.Fatalf("error = %v, want ordinary failure", got)
		}
		select {
		case report := <-reports:
			if report.Status != "error:mqtt timeout" {
				t.Fatalf("status = %q, want %q", report.Status, "error:mqtt timeout")
			}
		case <-time.After(time.Second):
			t.Fatal("ordinary failure was not reported")
		}
	})
}
