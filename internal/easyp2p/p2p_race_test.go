package easyp2p

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func raceTestLogger() *log.Logger { return log.New(io.Discard, "", 0) }

func raceEchoListener(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := l.Accept()
		ch <- result{c, err}
	}()
	dialed, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	got := <-ch
	if got.err != nil {
		t.Fatal(got.err)
	}
	return dialed, got.conn
}

func TestRaceCandidatesFirstVerifiedConnectionWins(t *testing.T) {
	winnerConn, winnerPeer := raceEchoListener(t)
	defer winnerPeer.Close()
	loserConn, loserPeer := raceEchoListener(t)
	defer loserPeer.Close()

	loserStarted := make(chan struct{})
	loserReleased := make(chan struct{})
	paths := []RacePath[net.Conn]{
		{
			Name: "slow",
			Dial: func(ctx context.Context) (net.Conn, error) {
				close(loserStarted)
				<-ctx.Done()
				close(loserReleased)
				return loserConn, nil
			},
			Close: func(c net.Conn) { _ = c.Close() },
		},
		{
			Name: "fast",
			Dial: func(ctx context.Context) (net.Conn, error) {
				<-loserStarted
				return winnerConn, nil
			},
			Close: func(c net.Conn) { _ = c.Close() },
		},
	}

	winner, err := RaceCandidates(context.Background(), paths, raceTestLogger())
	if err != nil {
		t.Fatalf("RaceCandidates: %v", err)
	}
	defer winner.Cancel()
	if winner.Name != "fast" || winner.Result != winnerConn {
		t.Fatalf("winner = %s, want fast with its connection", winner.Name)
	}

	select {
	case <-loserReleased:
	case <-time.After(time.Second):
		t.Fatal("loser attempt was not canceled")
	}
	if err := expectRacePeerClosed(loserPeer); err != nil {
		t.Fatalf("late loser connection remained open: %v", err)
	}
	if err := expectRacePeerOpen(winnerPeer); err != nil {
		t.Fatalf("winner connection was closed with the loser: %v", err)
	}
}

func TestRaceCandidatesLoserSupersededCauseIsTyped(t *testing.T) {
	winnerConn, winnerPeer := raceEchoListener(t)
	defer winnerPeer.Close()

	loserStarted := make(chan struct{})
	causeCh := make(chan error, 1)
	paths := []RacePath[net.Conn]{
		{
			Name: "loser",
			Dial: func(ctx context.Context) (net.Conn, error) {
				close(loserStarted)
				<-ctx.Done()
				causeCh <- context.Cause(ctx)
				return nil, ctx.Err()
			},
		},
		{
			Name: "lan",
			Dial: func(ctx context.Context) (net.Conn, error) {
				<-loserStarted
				return winnerConn, nil
			},
		},
	}

	winner, err := RaceCandidates(context.Background(), paths, raceTestLogger())
	if err != nil {
		t.Fatalf("RaceCandidates: %v", err)
	}
	defer winner.Cancel()

	var superseded *CandidateSupersededError
	cause := <-causeCh
	if !errors.As(cause, &superseded) {
		t.Fatalf("loser cause = %v, want CandidateSupersededError", cause)
	}
	if superseded.Winner != "lan" {
		t.Fatalf("superseded winner = %q, want lan", superseded.Winner)
	}
	if !errors.Is(cause, ErrCandidateSuperseded) {
		t.Fatal("typed cause does not unwrap to ErrCandidateSuperseded")
	}
}

func TestRaceCandidatesAllPathsFailWithoutRetry(t *testing.T) {
	wantErr := errors.New("no route")
	paths := []RacePath[net.Conn]{
		{Name: "a", Dial: func(ctx context.Context) (net.Conn, error) { return nil, wantErr }},
		{Name: "b", Dial: func(ctx context.Context) (net.Conn, error) { return nil, wantErr }},
	}

	_, err := RaceCandidates(context.Background(), paths, raceTestLogger())
	if !errors.Is(err, wantErr) {
		t.Fatalf("all-failed race error = %v, want joined %v", err, wantErr)
	}
}

func TestRaceCandidatesStopsOnParentCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 2)
	paths := []RacePath[net.Conn]{
		{Name: "a", Retry: true, Dial: func(ctx context.Context) (net.Conn, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}},
		{Name: "b", Retry: true, Dial: func(ctx context.Context) (net.Conn, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}},
	}

	finished := make(chan error, 1)
	go func() {
		_, err := RaceCandidates(ctx, paths, raceTestLogger())
		finished <- err
	}()
	<-started
	<-started
	cancel()

	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled race error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("race did not stop after parent cancel")
	}
}

func TestRaceCandidatesRetriesUntilSuccess(t *testing.T) {
	conn, peer := raceEchoListener(t)
	defer peer.Close()

	oldInterval := raceRetryInterval
	raceRetryInterval = 10 * time.Millisecond
	t.Cleanup(func() { raceRetryInterval = oldInterval })

	var calls atomic.Int32
	paths := []RacePath[net.Conn]{
		{
			Name:  "retrying",
			Retry: true,
			Dial: func(ctx context.Context) (net.Conn, error) {
				if calls.Add(1) == 1 {
					return nil, errors.New("transient failure")
				}
				return conn, nil
			},
		},
		{
			Name: "blocked",
			Dial: func(ctx context.Context) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
	}

	winner, err := RaceCandidates(context.Background(), paths, raceTestLogger())
	if err != nil {
		t.Fatalf("RaceCandidates: %v", err)
	}
	defer winner.Cancel()
	if winner.Name != "retrying" || winner.Result != conn {
		t.Fatalf("winner = %s, want retrying with its connection", winner.Name)
	}
	if calls.Load() != 2 {
		t.Fatalf("dial calls = %d, want 2", calls.Load())
	}
}

func TestServeRaceSupersedesInFlightAttemptAndContinues(t *testing.T) {
	firstConn, firstPeer := raceEchoListener(t)
	defer firstPeer.Close()
	secondConn, secondPeer := raceEchoListener(t)
	defer secondPeer.Close()

	attemptCauses := make(chan error, 4)
	publicArmed := make(chan struct{})
	var attempts atomic.Int32
	var lanDelivered atomic.Int32
	slowDial := func(ctx context.Context) (net.Conn, error) {
		switch attempts.Add(1) {
		case 1:
			close(publicArmed)
			<-ctx.Done()
			// 在途拨号被取代后，路径存活并立刻重试
			select {
			case attemptCauses <- context.Cause(ctx):
			default:
			}
			return nil, ctx.Err()
		case 2:
			return secondConn, nil
		default:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}

	paths := []RacePath[net.Conn]{
		{Name: "public", Retry: true, Dial: slowDial},
		{
			Name:  "lan",
			Retry: true,
			Dial: func(ctx context.Context) (net.Conn, error) {
				if lanDelivered.Add(1) == 1 {
					<-publicArmed
					return firstConn, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
	}

	delivered := make(chan RaceWinner[net.Conn], 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServeRace(ctx, paths, func(w RaceWinner[net.Conn]) {
			delivered <- w
		}, raceTestLogger())
	}()

	select {
	case w := <-delivered:
		if w.Name != "lan" || w.Result != firstConn {
			t.Fatalf("first delivery = %s, want lan with its connection", w.Name)
		}
	case <-time.After(time.Second):
		t.Fatal("first connection was not delivered")
	}

	select {
	case cause := <-attemptCauses:
		var superseded *CandidateSupersededError
		if !errors.As(cause, &superseded) || superseded.Winner != "lan" {
			t.Fatalf("in-flight attempt cause = %v, want lan supersede", cause)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight public attempt was not superseded")
	}

	select {
	case w := <-delivered:
		if w.Name != "public" || w.Result != secondConn {
			t.Fatalf("second delivery = %s, want public with its connection", w.Name)
		}
	case <-time.After(time.Second):
		t.Fatal("surviving path did not deliver its next connection")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ServeRace did not stop after cancel")
	}
}

func expectRacePeerClosed(peer net.Conn) error {
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err := peer.Read(make([]byte, 1))
	if err == nil {
		return io.ErrNoProgress
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return netErr
	}
	return nil
}

func expectRacePeerOpen(peer net.Conn) error {
	if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		return err
	}
	_, err := peer.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return nil
	}
	return err
}
