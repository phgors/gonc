package easyp2p

import (
	"bytes"
	"context"
	"testing"
)

var (
	_ func(context.Context, string, string, EasyP2PMPOptions) (*P2PConnInfo, error) = Easy_P2P_MPWithOptions
)

func TestEasyP2PMPOptionsNormalized(t *testing.T) {
	relay := &RelayPacketConn{}
	signal := &mqttSignalSession{}
	options := EasyP2PMPOptions{
		Bind:             "127.0.0.1:0",
		MultipathEnabled: true,
		RelayConn:        relay,
		Signal:           signal,
	}

	normalized := options.normalized()
	if normalized.LogWriter == nil {
		t.Fatal("nil LogWriter was not normalized")
	}
	if _, err := normalized.LogWriter.Write([]byte("discarded")); err != nil {
		t.Fatalf("normalized LogWriter.Write: %v", err)
	}
	if options.LogWriter != nil {
		t.Fatal("normalization mutated the input value")
	}
	if normalized.Bind != options.Bind || !normalized.MultipathEnabled {
		t.Fatalf("network options changed: %+v", normalized)
	}
	if normalized.RelayConn != relay || normalized.Signal != signal {
		t.Fatal("injected dependencies changed during normalization")
	}

	var logs bytes.Buffer
	options.LogWriter = &logs
	normalized = options.normalized()
	if normalized.LogWriter != &logs {
		t.Fatal("normalization replaced a supplied LogWriter")
	}
}
