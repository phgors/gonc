package easyp2p

// 执行器契约钉子：输入候选只读——clone 深拷贝语义 + 成对穿透后调用方
// 候选保持原样（端口 +100 等改写一律发生在执行器内部副本上）。

import (
	"context"
	"io"
	"reflect"
	"testing"
	"time"
)

// TestP2PAddressInfoCloneIsDeep 钉住 clone 的深拷贝语义：副本的切片
// 追加不得渗透回原候选。
func TestP2PAddressInfoCloneIsDeep(t *testing.T) {
	orig := &p2PAddressInfo{
		Network:                  "udp4",
		LocalLAN:                 "192.168.1.2:5000",
		LocalNAT:                 "203.0.113.2:5000",
		LocalNATType:             "easy",
		RemoteLAN:                "192.168.1.9:5001",
		RemoteNAT:                "203.0.113.9:5001",
		RemoteNATType:            "easy",
		RemoteUDP4NATAlternative: []string{"203.0.113.8:5001"},
	}
	dup := orig.clone()

	dup.LocalLAN = "192.168.1.2:5100"
	dup.RemoteUDP4NATAlternative[0] = "198.51.100.1:9"
	dup.RemoteUDP4NATAlternative = append(dup.RemoteUDP4NATAlternative, "198.51.100.2:9")

	if orig.LocalLAN != "192.168.1.2:5000" {
		t.Errorf("clone leaked scalar mutation: LocalLAN=%s", orig.LocalLAN)
	}
	if !reflect.DeepEqual(orig.RemoteUDP4NATAlternative, []string{"203.0.113.8:5001"}) {
		t.Errorf("clone leaked slice mutation: %v", orig.RemoteUDP4NATAlternative)
	}
}

// TestAutoP2PTCPTraversalLeavesCandidateUnchanged 成对 TCP 穿透前后，
// 调用方传入的候选必须逐字段不变。
func TestAutoP2PTCPTraversalLeavesCandidateUnchanged(t *testing.T) {
	addrA, addrB := reserveTCPAddrPair(t)
	infoA := loopbackP2PInfo(addrA, addrB)
	infoB := loopbackP2PInfo(addrB, addrA)

	snapshotA := *infoA
	snapshotB := *infoB
	snapshotAltA := append([]string(nil), infoA.RemoteUDP4NATAlternative...)
	snapshotAltB := append([]string(nil), infoB.RemoteUDP4NATAlternative...)

	serverResult := make(chan traversalResult, 1)
	serverReady := newReadyLogWriter()
	go runTCPTraversal(context.Background(), infoA, serverReady, serverResult)
	select {
	case <-serverReady.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server traversal listener was not prepared")
	}

	clientResult := make(chan traversalResult, 1)
	go runTCPTraversal(context.Background(), infoB, io.Discard, clientResult)

	for i := 0; i < 2; i++ {
		select {
		case got := <-serverResult:
			serverResult = nil
			if got.err != nil {
				t.Fatalf("server traversal failed: %v", got.err)
			}
			got.conn.Close()
		case got := <-clientResult:
			clientResult = nil
			if got.err != nil {
				t.Fatalf("client traversal failed: %v", got.err)
			}
			got.conn.Close()
		case <-time.After(5 * time.Second):
			t.Fatal("paired TCP traversal did not complete")
		}
	}

	if !reflect.DeepEqual(*infoA, snapshotA) || !reflect.DeepEqual(infoA.RemoteUDP4NATAlternative, snapshotAltA) {
		t.Errorf("candidate A mutated by executor:\n got  %+v\n want %+v", *infoA, snapshotA)
	}
	if !reflect.DeepEqual(*infoB, snapshotB) || !reflect.DeepEqual(infoB.RemoteUDP4NATAlternative, snapshotAltB) {
		t.Errorf("candidate B mutated by executor:\n got  %+v\n want %+v", *infoB, snapshotB)
	}
}
