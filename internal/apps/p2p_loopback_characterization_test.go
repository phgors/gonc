package apps

// P2P 会合建连链路的进程内特征化测试：信令走回环 hub（信令 seam 的
// 内存 adapter），STUN 走本地假应答器——不碰真 broker、不碰公网。
// 候选的 LAN 地址落在 127.0.0.1，TCP 穿透在同机完成；密码套件走 ss
// （ECDHE），协商后双向字节互传钉死整条 穿透→协商 链路。

import (
	"context"
	"io"
	"log"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/secure"
	pionstun "github.com/pion/stun/v3"
)

// startFakeSTUNResponder 在 127.0.0.1 上起一对（TCP/UDP）假 STUN 应答器，
// 对任何 BindingRequest 一律回应公网映射 203.0.113.10:45678（公网段地址
// 才能通过 validateNatIP；端口为定值，双端 NAT 候选一致）。
func startFakeSTUNResponder(t *testing.T) (tcpAddr, udpAddr string) {
	t.Helper()
	respond := func(payload []byte) []byte {
		req := &pionstun.Message{Raw: append([]byte(nil), payload...)}
		if err := req.Decode(); err != nil {
			return nil
		}
		resp := pionstun.MustBuild(
			pionstun.NewTransactionIDSetter(req.TransactionID),
			pionstun.BindingSuccess,
			&pionstun.XORMappedAddress{IP: net.ParseIP("203.0.113.10"), Port: 45678},
		)
		return resp.Raw
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake STUN tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				header := make([]byte, 20)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				body := make([]byte, int(header[2])<<8|int(header[3]))
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if resp := respond(append(header, body...)); resp != nil {
					c.Write(resp)
				}
			}(conn)
		}
	}()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake STUN udp: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := respond(buf[:n]); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()

	return ln.Addr().String(), pc.LocalAddr().String()
}

// TestP2PSessionOverLoopbackSignal 用回环信令驱动完整建连：双端
// Easy_P2P_MPWithOptions（地址交换 + 规划 + TCP 穿透）→ p2pSecureNegotiation
// （ss 套件）→ 协商连接双向字节互传。角色互补断言钉住规划器的镜像收敛。
func TestP2PSessionOverLoopbackSignal(t *testing.T) {
	stunTCP, stunUDP := startFakeSTUNResponder(t)

	settings := easyp2p.DefaultSessionSettings()
	settings.STUNServers = []string{"tcp://" + stunTCP, "udp://" + stunUDP}
	ctx, cancel := context.WithTimeout(
		easyp2p.WithSessionSettings(context.Background(), settings), 90*time.Second)
	defer cancel()

	hub := easyp2p.NewLoopbackSignalHub()
	sigA, err := hub.NewSession(ctx, io.Discard)
	if err != nil {
		t.Fatalf("loopback session A: %v", err)
	}
	defer sigA.Close()
	sigB, err := hub.NewSession(ctx, io.Discard)
	if err != nil {
		t.Fatalf("loopback session B: %v", err)
	}
	defer sigB.Close()

	const sessionUID = "loopback-characterization"
	dial := func(signal easyp2p.SignalingSession) (*easyp2p.P2PConnInfo, error) {
		return easyp2p.Easy_P2P_MPWithOptions(ctx, "tcp", sessionUID,
			easyp2p.EasyP2PMPOptions{Signal: signal, LogWriter: io.Discard})
	}

	type outcome struct {
		info *easyp2p.P2PConnInfo
		err  error
	}
	chA, chB := make(chan outcome, 1), make(chan outcome, 1)
	go func() { i, e := dial(sigA); chA <- outcome{i, e} }()
	go func() { i, e := dial(sigB); chB <- outcome{i, e} }()

	resA, resB := <-chA, <-chB
	if resA.err != nil {
		t.Fatalf("peer A dial: %v", resA.err)
	}
	if resB.err != nil {
		t.Fatalf("peer B dial: %v", resB.err)
	}
	if resA.info.IsClient == resB.info.IsClient {
		t.Fatalf("roles not complementary: both IsClient=%v", resA.info.IsClient)
	}

	newOpts := func() *P2PSessionOptions {
		return &P2PSessionOptions{
			Ctx:            ctx,
			SessionKey:     "characterization-session-key",
			NegotiationCfg: secure.NewNegotiationConfig(),
			Logger:         log.New(io.Discard, "", 0),
			LogWriter:      io.Discard,
		}
	}
	nA, err := p2pSecureNegotiation(newOpts(), resA.info, "ss")
	if err != nil {
		t.Fatalf("peer A negotiation: %v", err)
	}
	defer nA.Close()
	nB, err := p2pSecureNegotiation(newOpts(), resB.info, "ss")
	if err != nil {
		t.Fatalf("peer B negotiation: %v", err)
	}
	defer nB.Close()

	deadline := time.Now().Add(10 * time.Second)
	nA.SetDeadline(deadline)
	nB.SetDeadline(deadline)

	payload := []byte("ping over loopback-signaled p2p session")
	if _, err := nA.Write(payload); err != nil {
		t.Fatalf("A write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(nB, buf); err != nil {
		t.Fatalf("B read: %v", err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("A→B payload mismatch: %q", buf)
	}

	echo := []byte("pong")
	if _, err := nB.Write(echo); err != nil {
		t.Fatalf("B write: %v", err)
	}
	buf2 := make([]byte, len(echo))
	if _, err := io.ReadFull(nA, buf2); err != nil {
		t.Fatalf("A read: %v", err)
	}
	if string(buf2) != string(echo) {
		t.Fatalf("B→A payload mismatch: %q", buf2)
	}
}
