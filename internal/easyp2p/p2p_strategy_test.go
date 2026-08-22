package easyp2p

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestChoosePunchRoute(t *testing.T) {
	tests := []struct {
		name string
		info *P2PAddressInfo
		want punchRoute
	}{
		{
			name: "same LAN prefers the LAN address",
			info: &P2PAddressInfo{
				Network:   "tcp4",
				LocalLAN:  "192.168.1.10:1000",
				LocalNAT:  "192.168.1.10:1000",
				RemoteLAN: "192.168.1.20:2000",
				RemoteNAT: "192.168.1.20:2000",
			},
			want: punchRoute{RemoteAddr: "192.168.1.20:2000", Reason: "same LAN", InSameLAN: true, SameNAT: true, SimilarLAN: true},
		},
		{
			name: "different networks route via NAT",
			info: &P2PAddressInfo{
				Network:   "tcp4",
				LocalLAN:  "192.168.1.10:1000",
				LocalNAT:  "1.1.1.1:1000",
				RemoteLAN: "10.0.0.20:2000",
				RemoteNAT: "2.2.2.2:2000",
			},
			want: punchRoute{RemoteAddr: "2.2.2.2:2000", Reason: "different network"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := choosePunchRoute(tt.info)
			if got != tt.want {
				t.Fatalf("choosePunchRoute() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPlanPunchPorts(t *testing.T) {
	tests := []struct {
		name          string
		localNATType  string
		remoteNATType string
		isClient      bool
		inSameLAN     bool
		want          punchPorts
	}{
		{name: "same LAN never randomizes ports", localNATType: "hard", remoteNATType: "hard", isClient: true, inSameLAN: true, want: punchPorts{}},
		{name: "local easy vs remote hard randomizes destination", localNATType: "easy", remoteNATType: "hard", want: punchPorts{RandomDst: true}},
		{name: "local hard vs remote easy randomizes source", localNATType: "hard", remoteNATType: "easy", want: punchPorts{RandomSrc: true}},
		{name: "easy vs easy stays direct", localNATType: "easy", remoteNATType: "easy", want: punchPorts{}},
		{name: "hard vs hard client randomizes destination", localNATType: "hard", remoteNATType: "hard", isClient: true, want: punchPorts{RandomDst: true}},
		{name: "hard vs hard server randomizes source", localNATType: "hard", remoteNATType: "hard", isClient: false, want: punchPorts{RandomSrc: true}},
		{name: "symm vs symm client randomizes destination", localNATType: "symm", remoteNATType: "symm", isClient: true, want: punchPorts{RandomDst: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := planPunchPorts(tt.localNATType, tt.remoteNATType, tt.isClient, tt.inSameLAN)
			if got != tt.want {
				t.Fatalf("planPunchPorts() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPlanPunchTTL(t *testing.T) {
	tests := []struct {
		name      string
		isClient  bool
		network   string
		multiExit int
		shortTTL  int
		want      int
	}{
		{name: "server keeps default TTL", isClient: false, want: 64},
		{name: "client uses the configured short TTL", isClient: true, shortTTL: 3, want: 3},
		{name: "client on default short TTL keeps it", isClient: true, shortTTL: DefaultPunchingShortTTL, want: DefaultPunchingShortTTL},
		{name: "multi-exit IPv4 client deepens the short TTL", isClient: true, network: "udp4", multiExit: 2, shortTTL: DefaultPunchingShortTTL, want: 10},
		{name: "multi-exit IPv6 client keeps the short TTL", isClient: true, network: "udp6", multiExit: 2, shortTTL: DefaultPunchingShortTTL, want: DefaultPunchingShortTTL},
		{name: "single-exit IPv4 client keeps the short TTL", isClient: true, network: "udp4", multiExit: 1, shortTTL: DefaultPunchingShortTTL, want: DefaultPunchingShortTTL},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := planPunchTTL(tt.isClient, tt.network, tt.multiExit, tt.shortTTL)
			if got != tt.want {
				t.Fatalf("planPunchTTL() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestPlanUDPPingCount(t *testing.T) {
	tests := []struct {
		name         string
		inSameLAN    bool
		localNATType string
		remoteNAT    string
		want         int
	}{
		{name: "same LAN uses the short cadence", inSameLAN: true, localNATType: "hard", remoteNAT: "hard", want: 8},
		{name: "easy pair uses the short cadence", localNATType: "easy", remoteNAT: "easy", want: 8},
		{name: "non-easy pair waits for birthday replies", localNATType: "hard", remoteNAT: "easy", want: 4 + 7*2},
		{name: "symmetric pair waits for birthday replies", localNATType: "symm", remoteNAT: "symm", want: 4 + 7*2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := planUDPPingCount(tt.inSameLAN, tt.localNATType, tt.remoteNAT)
			if got != tt.want {
				t.Fatalf("planUDPPingCount() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestPlanUDPAttempt(t *testing.T) {
	lanInfo := &P2PAddressInfo{
		Network:       "udp4",
		LocalLAN:      "192.168.1.10:1000",
		LocalNAT:      "192.168.1.10:1000",
		LocalNATType:  "easy",
		RemoteLAN:     "192.168.1.20:2000",
		RemoteNAT:     "192.168.1.20:2000",
		RemoteNATType: "easy",
	}
	relayInfo := &P2PAddressInfo{
		Network:       "udp4",
		LocalLAN:      "192.168.1.10:1000",
		LocalNAT:      "3.3.3.3:1000",
		LocalNATType:  "hard",
		RemoteLAN:     "192.168.5.20:2000",
		RemoteNAT:     "4.4.4.4:2000",
		RemoteNATType: "relay",
	}

	t.Run("client uses the short TTL and direct ports on an easy LAN route", func(t *testing.T) {
		plan := planUDPAttempt(lanInfo, true, 0, 1, DefaultPunchingShortTTL)
		if plan.TTL != DefaultPunchingShortTTL || plan.Ports != (punchPorts{}) {
			t.Fatalf("LAN plan = %+v", plan)
		}
		if plan.RelayMode {
			t.Fatal("LAN plan flagged relay mode")
		}
	})

	t.Run("relay mode restores the default TTL and drops birthday ports", func(t *testing.T) {
		plan := planUDPAttempt(relayInfo, true, 0, 1, DefaultPunchingShortTTL)
		if !plan.RelayMode || plan.TTL != 64 || plan.Ports != (punchPorts{}) {
			t.Fatalf("relay plan = %+v", plan)
		}
	})

	t.Run("hard pair waits for the birthday reply window", func(t *testing.T) {
		plan := planUDPAttempt(relayInfo, false, 0, 1, DefaultPunchingShortTTL)
		relayInfo.RemoteNATType = "hard"
		defer func() { relayInfo.RemoteNATType = "relay" }()
		plan = planUDPAttempt(relayInfo, false, 0, 1, DefaultPunchingShortTTL)
		if plan.PingCount != 4+udpRPPTimeout*2 || !plan.Ports.RandomSrc {
			t.Fatalf("hard-pair plan = %+v", plan)
		}
	})
}

func TestPlanTCPAttempt(t *testing.T) {
	lanInfo := &P2PAddressInfo{
		Network:       "tcp4",
		LocalLAN:      "192.168.1.10:1000",
		LocalNAT:      "192.168.1.10:1000",
		LocalNATType:  "easy",
		RemoteLAN:     "192.168.1.20:2000",
		RemoteNAT:     "192.168.1.20:2000",
		RemoteNATType: "easy",
	}
	wanInfo := &P2PAddressInfo{
		Network:       "tcp4",
		LocalLAN:      "192.168.1.10:1000",
		LocalNAT:      "1.1.1.1:1000",
		LocalNATType:  "hard",
		RemoteLAN:     "192.168.5.20:2000",
		RemoteNAT:     "2.2.2.2:2000",
		RemoteNATType: "hard",
	}

	t.Run("round zero same-LAN attempt is unsynchronized", func(t *testing.T) {
		plan := planTCPAttempt(lanInfo, false, 0)
		if !plan.Route.InSameLAN || !plan.UnsynchronizedSameLAN {
			t.Fatalf("round-0 same-LAN plan = %+v", plan)
		}
		if plan.ActiveDialDelay != 0 {
			t.Fatalf("same-LAN server delay = %s, want 0", plan.ActiveDialDelay)
		}
	})

	t.Run("round one same-LAN attempt is synchronized", func(t *testing.T) {
		plan := planTCPAttempt(lanInfo, false, 1)
		if plan.UnsynchronizedSameLAN {
			t.Fatalf("round-1 same-LAN plan = %+v", plan)
		}
	})

	t.Run("passive WAN server staggers its dials", func(t *testing.T) {
		plan := planTCPAttempt(wanInfo, false, 0)
		if plan.ActiveDialDelay != 2*time.Second {
			t.Fatalf("WAN server delay = %s, want 2s", plan.ActiveDialDelay)
		}
		if !plan.Ports.RandomSrc {
			t.Fatalf("hard/hard server plan = %+v, want random source ports", plan)
		}
	})

	t.Run("client WAN attempt starts immediately with random destinations", func(t *testing.T) {
		plan := planTCPAttempt(wanInfo, true, 0)
		if plan.ActiveDialDelay != 0 {
			t.Fatalf("client delay = %s, want 0", plan.ActiveDialDelay)
		}
		if !plan.Ports.RandomDst {
			t.Fatalf("hard/hard client plan = %+v, want random destination ports", plan)
		}
	})
}

func TestSyncPunchRoundSkipsRoundZero(t *testing.T) {
	if err := syncPunchRound(context.Background(), "uid", nil, true, 0, nil); err != nil {
		t.Fatalf("round-0 sync = %v, want nil", err)
	}
}

func TestSyncPunchRoundFailureIsUnretryable(t *testing.T) {
	err := syncPunchRound(context.Background(), "uid", nil, true, 1, nil)
	if err == nil {
		t.Fatal("round-1 sync without a signal session = nil, want error")
	}
	if !IsUnRetryable(err) {
		t.Fatalf("round sync failure = %v, want unretryable", err)
	}
}

type recordingConn struct {
	net.Conn
	closed bool
}

func (c *recordingConn) Close() error {
	c.closed = true
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

func TestHandOverConnRechecksParentContext(t *testing.T) {
	want := errors.New("candidate superseded")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(want)

	conn := &recordingConn{}
	gotConn, err := handOverConn(ctx, conn)
	if gotConn != nil {
		t.Fatal("canceled hand-over returned a connection")
	}
	if !errors.Is(err, want) {
		t.Fatalf("canceled hand-over error = %v, want %v", err, want)
	}
	if !conn.closed {
		t.Fatal("canceled hand-over leaked the connection")
	}

	live := &recordingConn{}
	gotConn, err = handOverConn(context.Background(), live)
	if err != nil {
		t.Fatalf("live hand-over error = %v", err)
	}
	if gotConn != live {
		t.Fatal("live hand-over did not return the connection")
	}
	if live.closed {
		t.Fatal("live hand-over closed the connection")
	}
}
