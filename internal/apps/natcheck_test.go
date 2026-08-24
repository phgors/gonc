package apps

import (
	"fmt"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

// TestRenderNatCheckReport 钉死报告呈现：格式与旧 runNATChecker 内联打印
// 逐行一致（先失败行、后成功行、空行、汇总、出口地址清单）。
func TestRenderNatCheckReport(t *testing.T) {
	rep := &natCheckReport{
		Servers: 4,
		Elapsed: 1500 * time.Millisecond,
		Results: []*easyp2p.STUNResult{
			{Server: "stunA.example:3478", Network: "udp4", Err: fmt.Errorf("dial timeout")},
			{Server: "stunB.example:3478", Network: "udp4", Local: "192.168.1.5:51000", Nat: "203.0.113.7:51000", Remote: "198.51.100.2:3478"},
			{Server: "stunC.example:3478", Network: "udp6", Local: "[fd00::5]:51001", Nat: "[2001:db8::7]:51001", Remote: "[2001:db8::2]:3478"},
		},
		Addresses: []easyp2p.PunchingAddressInfo{
			{Network: "udp4", NatType: "EasyNAT", Lan: "203.0.113.7:51000", Nat: "203.0.113.7:51000"},
			{Network: "udp6", NatType: "FullCone", Lan: "[fd00::5]:51001", Nat: "[2001:db8::7]:51001"},
			{Network: "tcp4", NatType: "Symmetric", Lan: "192.168.1.5:51002", Nat: "203.0.113.9:51002"},
		},
	}

	got := renderNatCheckReport(rep)
	want := []string{
		"udp4://stunA.example:3478\t(failed, elapsed 0s)",
		"udp4://stunB.example:3478\t(elapsed 0s)",
		"    192.168.1.5:51000 -> 203.0.113.7:51000 -> 198.51.100.2:3478",
		"udp6://stunC.example:3478\t(elapsed 0s)",
		"    [fd00::5]:51001 -> [2001:db8::7]:51001 -> [2001:db8::2]:3478",
		"",
		"NAT Summary (4 STUN servers, 2 answers, elapsed 1.5s)",
		"-----------",
		"udp4 : 203.0.113.7:51000 (EasyNAT)",
		"udp6 : LAN=[fd00::5]:51001 | NAT=[2001:db8::7]:51001 (FullCone)",
		"tcp4 : LAN=192.168.1.5:51002 | NAT=203.0.113.9:51002 (Symmetric)",
	}
	if len(got) != len(want) {
		t.Fatalf("line count: got %d, want %d\ngot:\n%s", len(got), len(want), joinLines(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d:\n got  %q\n want %q", i, got[i], want[i])
		}
	}
}

// TestNatCheckReportOk 成功判据：有应答且有出口地址才算成功输出。
func TestNatCheckReportOk(t *testing.T) {
	withBoth := &natCheckReport{
		Results:   []*easyp2p.STUNResult{{Server: "s", Network: "udp4"}},
		Addresses: []easyp2p.PunchingAddressInfo{{Network: "udp4"}},
	}
	if !withBoth.ok() {
		t.Error("results+addresses should be ok")
	}
	noAddresses := &natCheckReport{Results: []*easyp2p.STUNResult{{Server: "s"}}}
	if noAddresses.ok() {
		t.Error("results without addresses should not be ok")
	}
	noResults := &natCheckReport{Addresses: []easyp2p.PunchingAddressInfo{{Network: "udp4"}}}
	if noResults.ok() {
		t.Error("addresses without results should not be ok")
	}
}

func joinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}
