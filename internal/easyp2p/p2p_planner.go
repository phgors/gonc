package easyp2p

import "time"

// 候选规划器：两端收敛于同一（候选、回合、角色）三元组的决胜单一来源。
// 确定性排序、镜像挑选、多出口过滤、角色矩阵、回合推进与 relay 保留全部是
// 纯数据决策；候选主循环退化为"问规划器、跑执行器"。

// SessionPlanInput 是一次 P2P 会话的候选决胜输入（两端各自构造，互为镜像）。
type SessionPlanInput struct {
	LocalAddresses                 []PunchingAddressInfo // 本端 STUN 探测地址
	RemoteAddresses                []PunchingAddressInfo // 对端交换来的地址
	PeerSupportsLANProbe           bool                  // 对端支持 LAN 直连探测
	PeerSupportsCanonicalLANProbe  bool                  // 对端支持方向无关的探测候选挑选
	LocalSupportsMultiExitUDPPunch bool                  // 本端支持多出口 UDP 并行打洞
	PeerSupportsMultiExitUDPPunch  bool                  // 对端支持多出口 UDP 并行打洞
	LocalPublicIPv4Count           int                   // 本端公网 IPv4 出口数
	LocalPublicIPv6Count           int                   // 本端公网 IPv6 出口数
	RemotePublicIPv4Count          int                   // 对端公网 IPv4 出口数
	RemotePublicIPv6Count          int                   // 对端公网 IPv6 出口数
}

// SessionPlan 是规划出的候选列表。
type SessionPlan struct {
	Candidates        []*p2PAddressInfo
	HaveCommonNetwork bool
}

// PlanSession 把地址对与能力收敛为确定性排序的候选列表（含镜像挑选的
// LANProbeOnly 候选、多出口 UDP 过滤与远端 NAT 备选地址填充）。
func PlanSession(in SessionPlanInput) SessionPlan {
	finalResults, lanProbeCandidates, haveCommonNetwork := buildBaseP2PCandidates(
		in.LocalAddresses,
		in.RemoteAddresses,
		in.PeerSupportsLANProbe,
	)
	if selected := selectLANProbeCandidate(lanProbeCandidates, in.PeerSupportsCanonicalLANProbe); selected != nil {
		finalResults = append(finalResults, selected)
	}

	// 为UDP条目填充 RemoteUDP4NATAlternative（对端的其他NAT地址）
	remoteUDP4NATs := make(map[string]struct{})
	for _, info := range finalResults {
		if isPunchableUDP4(info) {
			remoteUDP4NATs[info.RemoteNAT] = struct{}{}
		}
	}
	for _, info := range finalResults {
		if isPunchableUDP4(info) {
			for addr := range remoteUDP4NATs {
				if addr != info.RemoteNAT {
					info.RemoteUDP4NATAlternative = append(info.RemoteUDP4NATAlternative, addr)
				}
			}
		}
	}

	// 多出口UDP打洞模式：双方都支持且任一端有多个IPv4出口时，过滤掉tcp4候选
	if in.LocalSupportsMultiExitUDPPunch && in.PeerSupportsMultiExitUDPPunch {
		bothHaveIPv6 := in.LocalPublicIPv6Count > 0 && in.RemotePublicIPv6Count > 0
		eitherHasMultiIPv4 := in.LocalPublicIPv4Count > 1 || in.RemotePublicIPv4Count > 1
		if !bothHaveIPv6 && eitherHasMultiIPv4 {
			hasValidUDP4 := false
			for _, info := range finalResults {
				if isPunchableUDP4(info) {
					hasValidUDP4 = true
					break
				}
			}
			if hasValidUDP4 {
				filtered := finalResults[:0]
				for _, info := range finalResults {
					if info.Network != "tcp4" || info.LANProbeOnly {
						filtered = append(filtered, info)
					}
				}
				finalResults = filtered
			}
		}
	}

	return SessionPlan{
		Candidates:        sortP2PAddressInfos(finalResults),
		HaveCommonNetwork: haveCommonNetwork,
	}
}

// isPunchableUDP4 报告候选是否为可直接打洞的 udp4 条目。
func isPunchableUDP4(info *p2PAddressInfo) bool {
	return info.Network == "udp4" && !info.LANProbeOnly &&
		info.LocalNATType != "relay" && info.RemoteNATType != "relay"
}

// AttemptOutcome 记录一次已执行的尝试（Err 为 nil 表示成功）。
type AttemptOutcome struct {
	CandidateIndex int
	Err            error
}

// AttemptPlanInput 是下一次尝试的决策输入。
type AttemptPlanInput struct {
	Candidates     []*p2PAddressInfo // PlanSession 的输出
	RelayAvailable bool
	Multipath      bool
	History        []AttemptOutcome
	MaxRounds      int    // 0 表示默认 5
	RoleDebug      string // 调试用角色覆盖（"C"/"S"），保持决策纯函数化
}

// AttemptPlan 是决策输出：要么给出下一次尝试的（候选、回合、角色）三元组
// 与重试节奏，要么停止并携带成功/可重试语义。
type AttemptPlan struct {
	Stop           bool
	Success        bool // Stop 且已获得连接
	Retryable      bool // Stop 且整体值得重试
	CandidateIndex int
	Candidate      *p2PAddressInfo
	Round          int
	IsClient       bool
	RetryDelay     time.Duration // 非 Stop 决策失败后的重试等待（节奏归规划器）
}

const defaultPlanMaxRounds = 5

// attemptRetryDelay 是失败尝试之间的标准重试节奏。
const attemptRetryDelay = time.Second

// PlanNextAttempt 决定下一次尝试或停止。
func PlanNextAttempt(in AttemptPlanInput) AttemptPlan {
	maxRounds := in.MaxRounds
	if maxRounds <= 0 {
		maxRounds = defaultPlanMaxRounds
	}

	if n := len(in.History); n > 0 {
		last := in.History[n-1]
		if last.Err == nil && !in.Multipath {
			return AttemptPlan{Stop: true, Success: true}
		}
		if last.Err != nil && (isUnRetryable(last.Err) || n >= maxRounds) {
			return AttemptPlan{Stop: true, Retryable: !isUnRetryable(last.Err)}
		}
	}

	round := len(in.History) + 1
	relayAttempted := 0
	for _, outcome := range in.History {
		if idx := outcome.CandidateIndex; idx >= 0 && idx < len(in.Candidates) {
			c := in.Candidates[idx]
			if c.LocalNATType == "relay" || c.RemoteNATType == "relay" {
				relayAttempted++
			}
		}
	}

	for idx := len(in.History); idx < len(in.Candidates); idx++ {
		c := in.Candidates[idx]
		// 在最后一轮前至少保留一次 relay 尝试（若中继回退可用且尚未试过）
		if in.RelayAvailable && relayAttempted == 0 && round >= maxRounds &&
			c.LocalNATType != "relay" && c.RemoteNATType != "relay" {
			continue
		}
		return AttemptPlan{
			CandidateIndex: idx,
			Candidate:      c,
			Round:          round,
			IsClient:       planRole(c, in.RoleDebug),
			RetryDelay:     attemptRetryDelay,
		}
	}
	return AttemptPlan{Stop: true, Retryable: true}
}

// planRole 是角色矩阵的纯函数形态（selectRole 的 env 调试覆盖被提升为参数）。
func planRole(info *p2PAddressInfo, roleDebug string) bool {
	if roleDebug == "C" || roleDebug == "S" {
		return roleDebug == "C"
	}
	return selectRole(info)
}
