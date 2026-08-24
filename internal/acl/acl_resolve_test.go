package acl

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
)

// testRouteProbeOK 恒成功的测试探针：通配绑定时返回回环出站 IP
// （裁决类用例只关心 denied/解析，不需要真实路由判定）。
func testRouteProbeOK(local, remote *net.UDPAddr) (net.IP, bool) {
	if local != nil {
		return local.IP, true
	}
	return net.IPv4(127, 0, 0, 1), true
}

// probeRecorder 脚本化探针：按 "local->remote" 键命中成败表，记录全部
// 调用——本地优先序、协议族跳过、懒检回退等策略语义因此可裸测。
type probeRecorder struct {
	hits []string
	ok   map[string]bool
	ret  net.IP // 通配命中时返回的本端 IP
}

func (p *probeRecorder) probe(local, remote *net.UDPAddr) (net.IP, bool) {
	key := fmt.Sprintf("%v->%s", local, remote)
	p.hits = append(p.hits, key)
	if p.ok[key] {
		if local != nil {
			return local.IP, true
		}
		return p.ret, true
	}
	return nil, false
}

func mustUDPAddr(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return a
}

// loadTestACL 从规则文本建 ACL（deny_outbound 段按行拒绝对应目标）。
func loadTestACL(t *testing.T, denyLines ...string) *ACL {
	t.Helper()
	var b strings.Builder
	b.WriteString("[deny_outbound]\n")
	for _, l := range denyLines {
		b.WriteString(l + "\n")
	}
	path, err := writeTempACL(b.String())
	if err != nil {
		t.Fatalf("write temp acl: %v", err)
	}
	t.Cleanup(func() { os.Remove(path) })
	a, err := LoadACL(path)
	if err != nil {
		t.Fatalf("load acl: %v", err)
	}
	return a
}

// TestResolveAddrWithACLLocalPriority 本地优先序：高优本地候选全部远端
// 不可路由时才降级到次优，且选中后不再探测低优组合。
func TestResolveAddrWithACLLocalPriority(t *testing.T) {
	localA, localB := "192.168.1.10:0", "192.168.2.20:0"
	remote1, remote2 := "8.8.4.4:443", "1.1.1.1:443"

	rec := &probeRecorder{
		ok: map[string]bool{
			localA + "->" + remote1: false,
			localA + "->" + remote2: false,
			localB + "->" + remote1: true,
		},
	}
	_, rAddr, _, err := ResolveAddrWithACL(context.Background(), nil, "tcp",
		[]string{"192.168.1.10", "192.168.2.20"}, "8.8.4.4:443",
		rec.probe)
	if err != nil {
		t.Fatalf("ResolveAddrWithACL: %v", err)
	}
	// 远端唯一（8.8.4.4），高优本地 A 不可路由 → 降级 B 命中
	if got := rAddr.String(); got != "8.8.4.4:443" {
		t.Fatalf("远端 = %s, want 8.8.4.4:443", got)
	}
	if len(rec.hits) != 2 { // A 失败一次 + B 命中一次，无多余探测
		t.Fatalf("探测序列 %v, want 恰好两次", rec.hits)
	}
	if rec.hits[0] != localA+"->"+remote1 || rec.hits[1] != localB+"->"+remote1 {
		t.Fatalf("本地优先序错乱: %v", rec.hits)
	}
	_ = remote2
}

// TestResolveAddrWithACLLazyDeny IP 级拒绝：唯一候选被 IP 规则拒绝时
// 全拒报 denied（多候选回退路径经 DNS 注入混合候选不可达，由
// LocalPriority 的探测序用例间接覆盖顺序语义）。
func TestResolveAddrWithACLLazyDeny(t *testing.T) {
	a := loadTestACL(t, "8.8.4.4")
	rec := &probeRecorder{ok: map[string]bool{}}

	_, _, denied, err := ResolveAddrWithACL(context.Background(), a, "tcp",
		[]string{"192.168.1.10"}, "8.8.4.4:443", rec.probe)
	if !denied {
		t.Fatalf("唯一候选被拒应 denied, err=%v", err)
	}
	if len(rec.hits) != 0 {
		t.Fatalf("被拒候选不应触发探测: %v", rec.hits)
	}
}

// TestResolveAddrWithACLProbeExhaustErrors 探测穷尽：存在被拒候选时报
// ACL 拒绝语义；无任何拒绝时报不可达语义。
func TestResolveAddrWithACLProbeExhaustErrors(t *testing.T) {
	rec := &probeRecorder{ok: map[string]bool{}}

	_, _, denied, err := ResolveAddrWithACL(context.Background(), nil, "tcp",
		[]string{"192.168.1.10"}, "8.8.4.4:443", rec.probe)
	if denied {
		t.Fatalf("无 ACL 时不应 denied, err=%v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "no reachable") {
		t.Fatalf("不可达语义错误: %v", err)
	}

	a := loadTestACL(t, "0.0.0.0/0") // 拒绝一切 IPv4
	_, _, denied2, err2 := ResolveAddrWithACL(context.Background(), a, "tcp",
		[]string{"192.168.1.10"}, "8.8.4.4:443", rec.probe)
	if !denied2 {
		t.Fatalf("全拒应 denied, err=%v", err2)
	}
}

// TestResolveAddrWithACLWildcardLocal 通配本地：探针返回内核选定的出站
// IP，作为结果的本地地址回填。
func TestResolveAddrWithACLWildcardLocal(t *testing.T) {
	chosen := net.IPv4(203, 0, 113, 7)
	rec := &probeRecorder{ok: map[string]bool{"<nil>->8.8.4.4:443": true}, ret: chosen}

	lAddr, rAddr, _, err := ResolveAddrWithACL(context.Background(), nil, "udp",
		nil, "8.8.4.4:443", rec.probe)
	if err != nil {
		t.Fatalf("ResolveAddrWithACL: %v", err)
	}
	lu := lAddr.(*net.UDPAddr)
	ru := rAddr.(*net.UDPAddr)
	if !lu.IP.Equal(chosen) || lu.Port != 0 {
		t.Fatalf("本地地址 = %v, want %s:0", lAddr, chosen)
	}
	if !ru.IP.Equal(net.IPv4(8, 8, 4, 4)) || ru.Port != 443 {
		t.Fatalf("远端地址 = %v", rAddr)
	}
}
