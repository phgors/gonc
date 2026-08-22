package apps

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/secure"
)

func TestSocks5ServerDoesNotEnableP2PWithLANMode(t *testing.T) {
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-socks5server",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
	}
	if config.p2pWithLanMode {
		t.Fatal("P2P SOCKS5 service enabled p2pWithLanMode without an explicit option")
	}
	if !config.useMQTTWait {
		t.Fatal("P2P SOCKS5 service did not retain MQTT wait mode")
	}
}

func TestSocks5ServerEnablesP2PWithLANModeWhenExplicit(t *testing.T) {
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-socks5server",
		"-p2p-with-lan",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTWait || !config.keepOpen {
		t.Fatal("explicit -p2p-with-lan did not retain the SOCKS5 service's passive mode")
	}
}

func TestLANPassiveFlagSelectsLANOnlyMode(t *testing.T) {
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-lan-passive",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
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
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-p2p-with-lan",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
	}
	if !config.p2pWithLanMode {
		t.Fatal("-p2p-with-lan did not enable concurrent discovery")
	}
	if config.useMQTTWait || config.keepOpen || config.useLAN || config.useLANPassive {
		t.Fatal("-p2p-with-lan unexpectedly selected a role or LAN-only mode")
	}
}

func TestP2PWithLANUsesActiveApplicationRole(t *testing.T) {
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-p2p-with-lan",
		"-socks5local",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTHello || config.useMQTTWait || !config.keepOpen {
		t.Fatal("active application settings did not determine active P2P with LAN mode")
	}
}

func TestPrepareNetcatConfigEnablesEmbeddedActiveP2PWithLAN(t *testing.T) {
	config, err := PrepareNetcatConfigWithOptions(
		context.Background(),
		io.Discard,
		[]string{
			"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
			"-socks5local",
		},
		RunOptions{P2PWithLANMode: true},
	)
	if err != nil {
		t.Fatalf("PrepareNetcatConfigWithOptions: %v", err)
	}
	if !config.p2pWithLanMode || !config.useMQTTHello || config.useMQTTWait || !config.keepOpen {
		t.Fatal("embedded receive options did not enable active P2P with LAN mode")
	}
}

func TestP2PWithLANPassiveCLIRequiresKeepOpen(t *testing.T) {
	_, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-p2p", "A9f#K2m!Q7x@L4v$R8p%T6z",
		"-p2p-with-lan",
		"-mqtt-wait",
	})
	if err == nil {
		t.Fatal("passive -p2p-with-lan without -keep-open was accepted")
	}
}

func TestNewP2PAndLANPassivePaths(t *testing.T) {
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

	p2pPath, lanPath := newP2PAndLanPassivePaths(ctx, base)
	if p2pPath.id != p2pAndLanPassivePublicPath || p2pPath.opts.Ctx != ctx {
		t.Fatal("P2P path did not receive the mode context")
	}
	if !p2pPath.opts.WaitRendezvous || !p2pPath.opts.SendHello {
		t.Fatal("P2P path did not retain MQTT signaling")
	}
	if p2pPath.opts.UseLAN || p2pPath.opts.LANPassive {
		t.Fatal("P2P path retained LAN mode")
	}
	if p2pPath.opts.StatusSink == nil {
		t.Fatal("P2P path unexpectedly disabled status reporting")
	}

	if lanPath.id != p2pAndLanPassiveLANPath || lanPath.opts.Ctx != ctx {
		t.Fatal("LAN path did not receive the mode context")
	}
	if lanPath.opts.WaitRendezvous || lanPath.opts.SendHello {
		t.Fatal("LAN path still depends on MQTT signaling")
	}
	if !lanPath.opts.UseLAN || !lanPath.opts.LANPassive {
		t.Fatal("LAN path is not in passive LAN mode")
	}
	if lanPath.opts.Network != "tcp4" {
		t.Fatalf("LAN network = %q, want tcp4", lanPath.opts.Network)
	}
	if lanPath.opts.StatusSink != nil || !lanPath.quiet || !lanPath.reportConnected {
		t.Fatal("LAN path visibility policy is incorrect")
	}

	if !base.WithLANConcurrency || !base.UseLAN || base.Network != "any" {
		t.Fatal("building path options mutated the original options")
	}
}

func TestNewP2PAndLANPassivePathsUsesUDP4(t *testing.T) {
	base := &P2PSessionOptions{
		Ctx:          context.Background(),
		LogWriter:    io.Discard,
		Logger:       log.New(io.Discard, "", 0),
		UDPTransport: true,
	}

	_, lanPath := newP2PAndLanPassivePaths(context.Background(), base)
	if lanPath.opts.Network != "udp4" {
		t.Fatalf("LAN network = %q, want udp4", lanPath.opts.Network)
	}
}

func TestNewP2PAndLANActivePaths(t *testing.T) {
	publicCtx, cancelPublic := context.WithCancel(context.Background())
	defer cancelPublic()
	lanCtx, cancelLAN := context.WithCancel(context.Background())
	defer cancelLAN()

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

	publicPath, lanPath := newP2PAndLanActivePaths(publicCtx, lanCtx, base)
	if publicPath.id != p2pAndLanActivePublicPath || publicPath.opts.Ctx != publicCtx {
		t.Fatal("public active path identity or context is incorrect")
	}
	if !publicPath.opts.SendHello || publicPath.opts.UseLAN || publicPath.opts.LANPassive {
		t.Fatal("public active path did not retain MQTT hello or retained LAN mode")
	}
	if publicPath.opts.StatusSink == nil || publicPath.quiet {
		t.Fatal("public active path unexpectedly disabled normal status visibility")
	}

	if lanPath.id != p2pAndLanActiveLANPath || lanPath.opts.Ctx != lanCtx {
		t.Fatal("LAN active path identity or context is incorrect")
	}
	if lanPath.opts.WaitRendezvous || lanPath.opts.SendHello {
		t.Fatal("LAN active path still depends on MQTT signaling")
	}
	if !lanPath.opts.UseLAN || lanPath.opts.LANPassive || lanPath.opts.Network != "tcp4" {
		t.Fatal("LAN active path is not active tcp4 LAN mode")
	}
	if lanPath.opts.StatusSink != nil || !lanPath.quiet {
		t.Fatal("LAN active path visibility policy is incorrect")
	}

	if !base.WithLANConcurrency || !base.UseLAN || !base.LANPassive || base.Network != "any" {
		t.Fatal("building active path options mutated the original options")
	}
}

func TestNewP2PAndLANActivePathsUsesUDP4(t *testing.T) {
	base := &P2PSessionOptions{
		Ctx:          context.Background(),
		LogWriter:    io.Discard,
		Logger:       log.New(io.Discard, "", 0),
		UDPTransport: true,
	}

	_, lanPath := newP2PAndLanActivePaths(context.Background(), context.Background(), base)
	if lanPath.opts.Network != "udp4" {
		t.Fatalf("LAN network = %q, want udp4", lanPath.opts.Network)
	}
}

func TestP2PAndLANActiveRaceClosesLateLoser(t *testing.T) {
	publicConn, publicPeer := negotiatedPipe(t)
	defer publicPeer.Close()
	lanConn, lanPeer := negotiatedPipe(t)
	defer lanPeer.Close()

	publicStarted := make(chan struct{})
	publicReturned := make(chan struct{})
	opts := &P2PSessionOptions{
		Ctx:       context.Background(),
		LogWriter: io.Discard,
		Logger:    log.New(io.Discard, "", 0),
	}
	connect := func(pathOpts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
		if pathOpts.UseLAN {
			<-publicStarted
			return lanConn, nil
		}
		close(publicStarted)
		<-pathOpts.Ctx.Done()
		close(publicReturned)
		return publicConn, nil
	}

	winner, err := establishP2PAndLANActiveConnection(opts, false, connect)
	if err != nil {
		t.Fatalf("establishP2PAndLANActiveConnection: %v", err)
	}
	defer winner.cancel()
	defer winner.conn.Close()
	if winner.path.id != p2pAndLanActiveLANPath || winner.conn != lanConn {
		t.Fatal("LAN connection did not win the controlled race")
	}

	select {
	case <-publicReturned:
	case <-time.After(time.Second):
		t.Fatal("public loser did not observe cancellation")
	}
	if err := expectPeerClosed(publicPeer); err != nil {
		t.Fatalf("late public loser remained open: %v", err)
	}
	if err := expectPeerOpen(lanPeer); err != nil {
		t.Fatalf("LAN winner was closed with the loser: %v", err)
	}
}

func TestP2PAndLANActiveRaceMarksPublicLoserSuperseded(t *testing.T) {
	lanConn, lanPeer := negotiatedPipe(t)
	defer lanPeer.Close()

	publicStarted := make(chan struct{})
	publicCause := make(chan error, 1)
	opts := &P2PSessionOptions{
		Ctx:       context.Background(),
		LogWriter: io.Discard,
		Logger:    log.New(io.Discard, "", 0),
	}
	connect := func(pathOpts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
		if pathOpts.UseLAN {
			<-publicStarted
			return lanConn, nil
		}
		close(publicStarted)
		<-pathOpts.Ctx.Done()
		publicCause <- context.Cause(pathOpts.Ctx)
		return nil, pathOpts.Ctx.Err()
	}

	winner, err := establishP2PAndLANActiveConnection(opts, false, connect)
	if err != nil {
		t.Fatalf("establishP2PAndLANActiveConnection: %v", err)
	}
	defer winner.cancel()
	defer winner.conn.Close()
	if winner.path.id != p2pAndLanActiveLANPath {
		t.Fatal("LAN connection did not win the controlled race")
	}
	if cause := <-publicCause; !errors.Is(cause, errP2PCandidateSuperseded) {
		t.Fatalf("public cancellation cause = %v, want errP2PCandidateSuperseded", cause)
	}
}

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
		cancel(errP2PCandidateSuperseded)
		logger := log.New(io.Discard, "", 0)
		opts := &P2PSessionOptions{
			Ctx:        ctx,
			StatusSink: newP2PReportSink(server.URL, logger),
			Logger:     logger,
		}

		got := reportP2PDialError(opts, ctx, "superseded-session", context.Canceled)
		if !errors.Is(got, errP2PCandidateSuperseded) {
			t.Fatalf("error = %v, want errP2PCandidateSuperseded", got)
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

func TestRejectSupersededP2PConnectionClosesConnection(t *testing.T) {
	nconn, peer := negotiatedPipe(t)
	defer peer.Close()
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errP2PCandidateSuperseded)

	err := rejectSupersededP2PConnection(ctx, nconn)
	if !errors.Is(err, errP2PCandidateSuperseded) {
		t.Fatalf("error = %v, want errP2PCandidateSuperseded", err)
	}
	if err := expectPeerClosed(peer); err != nil {
		t.Fatalf("superseded connection remained open: %v", err)
	}
}

func TestP2PAndLANActiveRaceStopsBothWorkers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 2)
	finished := make(chan error, 1)
	opts := &P2PSessionOptions{
		Ctx:       ctx,
		LogWriter: io.Discard,
		Logger:    log.New(io.Discard, "", 0),
	}
	connect := func(pathOpts *P2PSessionOptions) (*secure.NegotiatedConn, error) {
		started <- struct{}{}
		<-pathOpts.Ctx.Done()
		return nil, pathOpts.Ctx.Err()
	}

	go func() {
		_, err := establishP2PAndLANActiveConnection(opts, true, connect)
		finished <- err
	}()
	<-started
	<-started
	cancel()

	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("active race returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("active race did not stop both workers")
	}
}

func negotiatedPipe(t *testing.T) (*secure.NegotiatedConn, net.Conn) {
	t.Helper()
	conn, peer := net.Pipe()
	return &secure.NegotiatedConn{
		TopLayer:   conn,
		ConnLayers: []net.Conn{conn},
	}, peer
}

func expectPeerClosed(peer net.Conn) error {
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		if errors.Is(err, io.ErrClosedPipe) {
			return nil
		}
		return err
	}
	_, err := peer.Read(make([]byte, 1))
	if err == nil {
		return io.ErrNoProgress
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return err
	}
	return nil
}

func expectPeerOpen(peer net.Conn) error {
	if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		return err
	}
	_, err := peer.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return nil
	}
	return err
}
