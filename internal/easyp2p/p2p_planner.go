package easyp2p

import (
	"sort"
	"strings"
	"time"
)

// 候选规划器：「候选怎么定」的单一归宿——候选代数（构建/配对剪枝/镜像
// 挑选/排序/角色矩阵）与（候选、回合、角色）三元组决胜同文件收口。
// 确定性排序、镜像挑选、多出口过滤、角色矩阵、回合推进与 relay 保留全部是
// 纯数据决策；候选主循环退化为"问规划器、跑执行器"。

// sessionPlanInput 是一次 P2P 会话的候选决胜输入（两端各自构造，互为镜像）。
type sessionPlanInput struct {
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

// sessionPlan 是规划出的候选列表。
type sessionPlan struct {
	Candidates        []*p2PAddressInfo
	HaveCommonNetwork bool
}

// planSession 把地址对与能力收敛为确定性排序的候选列表（含镜像挑选的
// LANProbeOnly 候选、多出口 UDP 过滤与远端 NAT 备选地址填充）。
func planSession(in sessionPlanInput) sessionPlan {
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

	return sessionPlan{
		Candidates:        sortP2PAddressInfos(finalResults),
		HaveCommonNetwork: haveCommonNetwork,
	}
}

// isPunchableUDP4 报告候选是否为可直接打洞的 udp4 条目。
func isPunchableUDP4(info *p2PAddressInfo) bool {
	return info.Network == "udp4" && !info.LANProbeOnly &&
		info.LocalNATType != "relay" && info.RemoteNATType != "relay"
}

// attemptOutcome 记录一次已执行的尝试（Err 为 nil 表示成功）。
type attemptOutcome struct {
	CandidateIndex int
	Err            error
}

// attemptPlanInput 是下一次尝试的决策输入。
type attemptPlanInput struct {
	Candidates     []*p2PAddressInfo // planSession 的输出
	RelayAvailable bool
	History        []attemptOutcome
	MaxRounds      int    // 0 表示默认 5
	RoleDebug      string // 调试用角色覆盖（"C"/"S"），保持决策纯函数化
}

// attemptPlan 是决策输出：要么给出下一次尝试的（候选、回合、角色）三元组
// 与重试节奏，要么停止并携带成功/可重试语义。
type attemptPlan struct {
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

// planNextAttempt 决定下一次尝试或停止。
func planNextAttempt(in attemptPlanInput) attemptPlan {
	maxRounds := in.MaxRounds
	if maxRounds <= 0 {
		maxRounds = defaultPlanMaxRounds
	}

	if n := len(in.History); n > 0 {
		last := in.History[n-1]
		if last.Err == nil {
			return attemptPlan{Stop: true, Success: true}
		}
		if last.Err != nil && (isUnRetryable(last.Err) || n >= maxRounds) {
			return attemptPlan{Stop: true, Retryable: !isUnRetryable(last.Err)}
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
		return attemptPlan{
			CandidateIndex: idx,
			Candidate:      c,
			Round:          round,
			IsClient:       planRole(c, in.RoleDebug),
			RetryDelay:     attemptRetryDelay,
		}
	}
	return attemptPlan{Stop: true, Retryable: true}
}

// planRole 是角色矩阵的纯函数形态（selectRole 的 env 调试覆盖被提升为参数）。
func planRole(info *p2PAddressInfo, roleDebug string) bool {
	if roleDebug == "C" || roleDebug == "S" {
		return roleDebug == "C"
	}
	return selectRole(info)
}

// ── 候选代数 ────────────────────────────────────────────────────────
//
// 候选的构建、配对剪枝、LAN 探测镜像挑选、优先级排序与角色矩阵同属
// 「候选怎么定」这一概念，自 p2p.go 归家至此；地址工具（extractIP/
// isSameLAN）与 LAN 探测谓词（lan_probe.go）为跨模块共享，不在其列。

// lanProbeCandidate 是被降级为"仅 LAN 探测"的候选及其两端原始顺序
// （用于确定性挑选）。
type lanProbeCandidate struct {
	info        *p2PAddressInfo
	localOrder  int
	remoteOrder int
}

// buildBaseP2PCandidates 把本端与对端地址按同网络协议两两配对成候选并
// 按双方 NAT 类型剪枝：TCP 且双侧均非 easy 的组合不可打，symm×symm 与
// 非同网的例外降级为仅 LAN 探测候选（需对端支持且双侧皆私网地址）。
// 返回常规候选、LAN 探测候选与是否存在共同网络。
func buildBaseP2PCandidates(localAddresses, remoteAddresses []PunchingAddressInfo, peerSupportsLANProbe bool) (
	finalResults []*p2PAddressInfo,
	lanProbeCandidates []lanProbeCandidate,
	haveCommonNetwork bool,
) {
	for localOrder, myNetInfo := range localAddresses {
		network := myNetInfo.Network
		myNATType := myNetInfo.NatType
		myLAN := myNetInfo.Lan
		myNAT := myNetInfo.Nat

		for remoteOrder, remoteNetInfo := range remoteAddresses {
			if remoteNetInfo.Network != network {
				continue
			}
			haveCommonNetwork = true
			remoteNATType := remoteNetInfo.NatType
			remoteLAN := remoteNetInfo.Lan
			remoteNAT := remoteNetInfo.Nat

			item := &p2PAddressInfo{
				Network:       network,
				LocalLAN:      myLAN,
				LocalNAT:      myNAT,
				LocalNATType:  myNATType,
				RemoteLAN:     remoteLAN,
				RemoteNAT:     remoteNAT,
				RemoteNATType: remoteNATType,
			}

			if getNATTypePriority(myNATType) == 0 || getNATTypePriority(remoteNATType) == 0 {
				continue
			}

			sameNAT, similarLAN := compareP2PAddresses(item)

			if myNATType == "symm" && remoteNATType == "symm" {
				if !sameNAT || !similarLAN {
					if peerSupportsLANProbe && strings.HasPrefix(network, "tcp") && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			if strings.HasPrefix(network, "tcp") && (!sameNAT || !similarLAN) {
				if myNATType != "easy" && remoteNATType != "easy" {
					if peerSupportsLANProbe && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			finalResults = append(finalResults, item)
		}
	}
	return finalResults, lanProbeCandidates, haveCommonNetwork
}

// canonicalLANProbeCandidateKey 生成方向无关的候选键：两端各自计算得到
// 同一键，取代旧版"按对端顺序"的挑选（需对端能力协商支持）。
func canonicalLANProbeCandidateKey(info *p2PAddressInfo) string {
	localEndpoint := info.LocalNATType + "\x00" + info.LocalLAN + "\x00" + info.LocalNAT
	remoteEndpoint := info.RemoteNATType + "\x00" + info.RemoteLAN + "\x00" + info.RemoteNAT
	if localEndpoint > remoteEndpoint {
		localEndpoint, remoteEndpoint = remoteEndpoint, localEndpoint
	}
	return info.Network + "\x00" + localEndpoint + "\x00" + remoteEndpoint
}

// selectLANProbeCandidate 选出唯一的 LAN 探测候选：对端支持规范化挑选时
// 按 canonical 键取最小，否则回退到按对端优先的顺序挑选。
func selectLANProbeCandidate(candidates []lanProbeCandidate, peerSupportsCanonical bool) *p2PAddressInfo {
	if len(candidates) == 0 {
		return nil
	}
	if !peerSupportsCanonical {
		selected := candidates[0]
		for _, candidate := range candidates[1:] {
			if candidate.remoteOrder < selected.remoteOrder ||
				(candidate.remoteOrder == selected.remoteOrder && candidate.localOrder < selected.localOrder) {
				selected = candidate
			}
		}
		return selected.info
	}

	selected := candidates[0].info
	selectedKey := canonicalLANProbeCandidateKey(selected)
	for _, candidate := range candidates[1:] {
		key := canonicalLANProbeCandidateKey(candidate.info)
		if key < selectedKey {
			selected = candidate.info
			selectedKey = key
		}
	}
	return selected
}

// compareP2PAddresses 比较候选两侧：是否同一 NAT 出口（或 NAT IP 同网段）
// 与两侧 LAN 是否同网段——共同决定 TCP 打洞的可行路径。
func compareP2PAddresses(info *p2PAddressInfo) (sameNATIP bool, similarLAN bool) {
	natIP1 := extractIP(info.LocalNAT)
	natIP2 := extractIP(info.RemoteNAT)
	sameNATIP = (natIP1 != "" && natIP2 != "" && natIP1 == natIP2)
	if !sameNATIP {
		// LAN MODE
		sameNATIP = isSameLAN(natIP1, natIP2)
	}

	lanIP1 := extractIP(info.LocalLAN)
	lanIP2 := extractIP(info.RemoteLAN)
	similarLAN = isSameLAN(lanIP1, lanIP2)
	return
}

// selectRole 决定本端在打洞中的角色（true=客户端主动发包，false=服务端
// 先等待）。easy/hard/symm 组合按矩阵定向（见下），对称情形以地址哈希
// 决胜保证两端收敛到互补角色。纯函数：调试用的角色覆盖由规划器
// planRole 以参数施加，本函数不读环境变量。
func selectRole(p2pInfo *p2PAddressInfo) bool {
	//easy  -  easy		go Compare
	//easy  -  hard		S - C
	//easy  -  symm		S - C

	//hard  -  easy		C - S
	//hard  -  hard		go Compare
	//hard  -  symm		C - S

	//symm  -  easy		C - S
	//symm  -  hard		S - C

	//relay和哪个NAT类型都不需要讲究谁先主动打，反正relay有公网ip，且假设不应该有防火墙
	//其他包括relay的	go Compare

	//return true means C, false means S

	if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "symm" {
		return false
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "symm" {
		return true
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else {
		return strings.Compare(calculateMD5(p2pInfo.LocalLAN+p2pInfo.LocalNAT), calculateMD5(p2pInfo.RemoteLAN+p2pInfo.RemoteNAT)) <= 0
	}
}

// getNetworkPriority 网络协议的排序优先级（越大越优先，TCP 优先于 UDP）。
func getNetworkPriority(network string) int {
	switch network {
	case "tcp6":
		return 4
	case "tcp4":
		return 3
	case "udp6":
		return 2
	case "udp4":
		return 1
	default:
		return 0 // 未知网络类型优先级最低
	}
}

// getNATTypePriority NAT 类型的排序优先级（easy > hard > symm > relay）。
func getNATTypePriority(natType string) int {
	switch natType {
	case "easy":
		return 4
	case "hard":
		return 3
	case "symm":
		return 2
	case "relay":
		return 1
	default:
		return 0 // 未知 NAT 类型优先级最低
	}
}

// sortP2PAddressInfos 返回按优先级排序的候选副本（不动原切片）：先按
// 网络协议、再按双方 NAT 类型组合分，最后以方向无关的地址序兜底，
// 确保两端收敛到同一顺序。
func sortP2PAddressInfos(addrs []*p2PAddressInfo) []*p2PAddressInfo {
	// 排序副本，避免改动调用方的原切片
	sortedAddrs := make([]*p2PAddressInfo, len(addrs))
	copy(sortedAddrs, addrs)

	sort.Slice(sortedAddrs, func(i, j int) bool {
		a := sortedAddrs[i]
		b := sortedAddrs[j]

		// nil 指针优先级最低
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}

		// 1. 主要排序：网络类型优先级
		netPriorityA := getNetworkPriority(a.Network)
		netPriorityB := getNetworkPriority(b.Network)

		if netPriorityA != netPriorityB {
			return netPriorityA > netPriorityB // 优先级高的在前
		}

		// 2. 次要排序：双方 NAT 类型的组合分
		localNATPriorityA := getNATTypePriority(a.LocalNATType)
		remoteNATPriorityA := getNATTypePriority(a.RemoteNATType)
		combinedNATPriorityA := localNATPriorityA + remoteNATPriorityA

		localNATPriorityB := getNATTypePriority(b.LocalNATType)
		remoteNATPriorityB := getNATTypePriority(b.RemoteNATType)
		combinedNATPriorityB := localNATPriorityB + remoteNATPriorityB

		if combinedNATPriorityA != combinedNATPriorityB {
			return combinedNATPriorityA > combinedNATPriorityB // 组合分数高的在前
		}

		// 3. 确定性 tiebreaker：方向无关的地址排序，两端算出同一顺序
		addrA1, addrA2 := a.LocalNAT+"|"+a.LocalLAN, a.RemoteNAT+"|"+a.RemoteLAN
		if addrA1 > addrA2 {
			addrA1, addrA2 = addrA2, addrA1
		}
		addrB1, addrB2 := b.LocalNAT+"|"+b.LocalLAN, b.RemoteNAT+"|"+b.RemoteLAN
		if addrB1 > addrB2 {
			addrB1, addrB2 = addrB2, addrB1
		}
		if addrA1 != addrB1 {
			return addrA1 < addrB1
		}
		return addrA2 < addrB2
	})

	return sortedAddrs
}
