package easyp2p

import (
	"errors"
	"testing"
)

func plannerSessionMirroredInput(t *testing.T) (SessionPlanInput, SessionPlanInput) {
	t.Helper()
	localA := []PunchingAddressInfo{
		{Network: "tcp4", Lan: "10.192.156.114:64568", Nat: "106.39.145.5:43320", NatType: "hard"},
		{Network: "tcp4", Lan: "10.192.156.114:64568", Nat: "223.71.76.129:3336", NatType: "symm"},
	}
	localB := []PunchingAddressInfo{
		{Network: "tcp4", Lan: "10.192.156.114:64571", Nat: "106.39.145.5:40070", NatType: "symm"},
		{Network: "tcp4", Lan: "10.192.156.114:64571", Nat: "223.71.76.129:30144", NatType: "hard"},
	}
	a := SessionPlanInput{
		LocalAddresses:                localA,
		RemoteAddresses:               localB,
		PeerSupportsLANProbe:          true,
		PeerSupportsCanonicalLANProbe: true,
	}
	b := SessionPlanInput{
		LocalAddresses:                localB,
		RemoteAddresses:               localA,
		PeerSupportsLANProbe:          true,
		PeerSupportsCanonicalLANProbe: true,
	}
	return a, b
}

func assertMirror(t *testing.T, a, b *p2PAddressInfo) {
	t.Helper()
	if a.Network != b.Network ||
		a.LocalLAN != b.RemoteLAN || a.LocalNAT != b.RemoteNAT || a.LocalNATType != b.RemoteNATType ||
		a.RemoteLAN != b.LocalLAN || a.RemoteNAT != b.LocalNAT || a.RemoteNATType != b.LocalNATType {
		t.Fatalf("candidates are not mirrors:\nA=%+v\nB=%+v", a, b)
	}
}

// 两端收敛不变量：镜像输入产出镜像的候选序列（同位次候选互为镜像）。
func TestPlanSessionMirrorsAcrossEndpoints(t *testing.T) {
	inA, inB := plannerSessionMirroredInput(t)
	planA := PlanSession(inA)
	planB := PlanSession(inB)
	if len(planA.Candidates) == 0 || len(planA.Candidates) != len(planB.Candidates) {
		t.Fatalf("mirrored plans diverge in length: A=%d B=%d", len(planA.Candidates), len(planB.Candidates))
	}
	for i := range planA.Candidates {
		assertMirror(t, planA.Candidates[i], planB.Candidates[i])
	}
}

func TestPlanSessionReportsNoCommonNetwork(t *testing.T) {
	plan := PlanSession(SessionPlanInput{
		LocalAddresses:  []PunchingAddressInfo{{Network: "tcp4", NatType: "easy", Lan: "1.2.3.4:1", Nat: "1.2.3.4:1"}},
		RemoteAddresses: []PunchingAddressInfo{{Network: "udp4", NatType: "easy", Lan: "5.6.7.8:2", Nat: "5.6.7.8:2"}},
	})
	if plan.HaveCommonNetwork || len(plan.Candidates) != 0 {
		t.Fatalf("plan = %+v, want no common network", plan)
	}
}

// 多出口 UDP 过滤：双方都支持且任一端多 IPv4 出口时，tcp4 候选被裁掉。
func TestPlanSessionFiltersTCP4ForMultiExitUDPPunch(t *testing.T) {
	plan := PlanSession(SessionPlanInput{
		LocalAddresses: []PunchingAddressInfo{
			{Network: "tcp4", NatType: "easy", Lan: "1.1.1.1:1", Nat: "2.2.2.2:1"},
			{Network: "udp4", NatType: "easy", Lan: "1.1.1.1:2", Nat: "2.2.2.2:2"},
		},
		RemoteAddresses: []PunchingAddressInfo{
			{Network: "tcp4", NatType: "easy", Lan: "3.3.3.3:1", Nat: "4.4.4.4:1"},
			{Network: "udp4", NatType: "easy", Lan: "3.3.3.3:2", Nat: "4.4.4.4:2"},
		},
		LocalSupportsMultiExitUDPPunch: true,
		PeerSupportsMultiExitUDPPunch:  true,
		LocalPublicIPv4Count:           2,
	})
	for _, c := range plan.Candidates {
		if c.Network == "tcp4" {
			t.Fatalf("multi-exit plan kept a tcp4 candidate: %+v", c)
		}
	}
}

func plannerCandidates(n int) []*p2PAddressInfo {
	candidates := make([]*p2PAddressInfo, 0, n)
	for i := 0; i < n; i++ {
		relay := "hard"
		if i == n-1 {
			relay = "relay"
		}
		candidates = append(candidates, &p2PAddressInfo{
			Network:       "tcp4",
			LocalLAN:      "10.0.0.1:1000",
			LocalNAT:      "1.1.1.1:1000",
			LocalNATType:  "hard",
			RemoteLAN:     "10.0.0.2:2000",
			RemoteNAT:     "2.2.2.2:2000",
			RemoteNATType: relay,
		})
	}
	return candidates
}

func failedHistory(n int) []AttemptOutcome {
	history := make([]AttemptOutcome, 0, n)
	for i := 0; i < n; i++ {
		history = append(history, AttemptOutcome{CandidateIndex: i, Err: errors.New("timeout")})
	}
	return history
}

// 回合推进：第 N 次尝试拿第 N 个候选、回合号为 N。
func TestPlanNextAttemptAdvancesCandidateAndRound(t *testing.T) {
	candidates := plannerCandidates(5)
	history := failedHistory(2)

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: history})
	if plan.Stop || plan.CandidateIndex != 2 || plan.Candidate != candidates[2] || plan.Round != 3 {
		t.Fatalf("plan = %+v, want candidate 2 at round 3", plan)
	}
	if plan.IsClient != planRole(candidates[2], "") {
		t.Fatal("plan role does not match the role matrix")
	}
}

// 不可重试失败：立即停止且整体不可重试。
func TestPlanNextAttemptStopsOnUnretryableFailure(t *testing.T) {
	candidates := plannerCandidates(5)
	history := []AttemptOutcome{{CandidateIndex: 0, Err: wrapUnRetryable(errors.New("round sync failed"))}}

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: history})
	if !plan.Stop || plan.Retryable {
		t.Fatalf("plan = %+v, want unretryable stop", plan)
	}
}

// 回合耗尽：达到 maxRounds 后停止，整体仍可重试。
func TestPlanNextAttemptStopsAtMaxRounds(t *testing.T) {
	candidates := plannerCandidates(6)
	history := failedHistory(5)

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: history, RelayAvailable: false})
	if !plan.Stop || !plan.Retryable {
		t.Fatalf("plan = %+v, want retryable stop at max rounds", plan)
	}
}

// 最后一轮的 relay 保留：relay 可用且尚未尝试 relay 时，最后一轮跳过非 relay
// 候选、直取 relay 候选（历史失配场景：同轮不同候选的收敛点）。
func TestPlanNextAttemptReservesRelayForFinalRound(t *testing.T) {
	candidates := plannerCandidates(5) // index 4 是 relay
	history := failedHistory(4)        // 第 5 次尝试，round=5=maxRounds

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, RelayAvailable: true, History: history})
	if plan.Stop {
		t.Fatalf("plan stopped: %+v, want relay reservation", plan)
	}
	if plan.CandidateIndex != 4 || plan.Candidate.RemoteNATType != "relay" || plan.Round != 5 {
		t.Fatalf("plan = %+v, want relay candidate at round 5", plan)
	}
}

// 成功：非 multipath 立即停（Success），multipath 继续收集。
func TestPlanNextAttemptSuccessSemantics(t *testing.T) {
	candidates := plannerCandidates(5)
	success := []AttemptOutcome{{CandidateIndex: 0}}

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: success})
	if !plan.Stop || !plan.Success {
		t.Fatalf("plan = %+v, want successful stop", plan)
	}

	plan = PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: success, Multipath: true})
	if plan.Stop || plan.CandidateIndex != 1 {
		t.Fatalf("multipath plan = %+v, want continue with candidate 1", plan)
	}
}

// 候选耗尽：停止且可重试。
func TestPlanNextAttemptStopsWhenCandidatesExhausted(t *testing.T) {
	candidates := plannerCandidates(2)
	history := failedHistory(2)

	plan := PlanNextAttempt(AttemptPlanInput{Candidates: candidates, History: history})
	if !plan.Stop || !plan.Retryable {
		t.Fatalf("plan = %+v, want retryable stop on exhaustion", plan)
	}
}

// 角色矩阵：镜像候选的角色互补（历史失配过的场景——角色失配）。
func TestPlannerRoleMatrixComplementary(t *testing.T) {
	tests := []struct {
		local, remote string
	}{
		{"easy", "hard"},
		{"easy", "symm"},
		{"hard", "easy"},
		{"hard", "symm"},
		{"symm", "easy"},
		{"symm", "hard"},
		{"hard", "hard"},
		{"symm", "symm"},
		{"easy", "easy"},
	}
	for _, tt := range tests {
		a := &p2PAddressInfo{LocalNATType: tt.local, RemoteNATType: tt.remote, LocalLAN: "10.0.0.1:1", LocalNAT: "1.1.1.1:1", RemoteLAN: "10.0.0.2:2", RemoteNAT: "2.2.2.2:2"}
		b := &p2PAddressInfo{LocalNATType: tt.remote, RemoteNATType: tt.local, LocalLAN: "10.0.0.2:2", LocalNAT: "2.2.2.2:2", RemoteLAN: "10.0.0.1:1", RemoteNAT: "1.1.1.1:1"}
		if planRole(a, "") == planRole(b, "") {
			t.Fatalf("mirrored %s/%s candidates selected the same role", tt.local, tt.remote)
		}
	}
}

// 同轮同候选：两端在相同长度的历史下，取到的候选互为镜像。
func TestPlanNextAttemptSameRoundMirroredCandidate(t *testing.T) {
	inA, inB := plannerSessionMirroredInput(t)
	planA := PlanSession(inA)
	planB := PlanSession(inB)
	if len(planA.Candidates) == 0 {
		t.Fatal("mirrored session plans are empty")
	}

	for round := 1; round <= len(planA.Candidates); round++ {
		history := failedHistory(round - 1)
		da := PlanNextAttempt(AttemptPlanInput{Candidates: planA.Candidates, History: history})
		db := PlanNextAttempt(AttemptPlanInput{Candidates: planB.Candidates, History: history})
		if da.Round != db.Round || da.Round != round {
			t.Fatalf("round %d: decisions diverge (%d vs %d)", round, da.Round, db.Round)
		}
		if da.Stop != db.Stop {
			t.Fatalf("round %d: stop decisions diverge", round)
		}
		if !da.Stop {
			assertMirror(t, da.Candidate, db.Candidate)
		}
	}
}
