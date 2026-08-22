package easyp2p

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v3"
	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// NetworksForStun 把用户给出的网络标识展开为按序探测的协议清单
// （any 默认 tcp6/tcp4/udp4，TCP 优先）。
func NetworksForStun(network string) ([]string, error) {
	switch network {
	case "any":
		return []string{"tcp6", "tcp4", "udp4"}, nil
	case "any6":
		return []string{"tcp6"}, nil
	case "any4":
		return []string{"tcp4", "udp4"}, nil
	case "tcp":
		return []string{"tcp6", "tcp4"}, nil
	case "udp":
		return []string{"udp6", "udp4"}, nil
	case "tcp6", "tcp4", "udp6", "udp4":
		return []string{network}, nil
	default:
		return nil, fmt.Errorf("unsupported network type: '%s'", network)
	}
}

// STUNResult 是一次 STUN 请求的结果（内部收集单元，也是对外返回类型）。
type STUNResult struct {
	Index   int           // 该服务器在清单中的原始序号
	Network string        // 探测协议（tcp4/udp6 等）
	Local   string        // 本地 IP:port
	Nat     string        // STUN 返回的 NAT 公网 IP:port
	Remote  string        // STUN 服务器地址
	Elapsed time.Duration // 耗时
	Err     error         // 请求错误（成功为 nil）
}

// validateNatIP 校验 STUN 返回的 NAT IP：不得为私有/保留地址，
// 也不得与 STUN 服务器自身 IP 相同（防伪结果）。
func validateNatIP(natIP net.IP, remoteAddr net.Addr) error {
	if natIP == nil {
		return fmt.Errorf("NAT IP is nil")
	}

	// 私有/保留段检查
	if natIP.IsPrivate() || natIP.IsLoopback() || natIP.IsLinkLocalUnicast() || natIP.IsLinkLocalMulticast() || natIP.IsUnspecified() {
		return fmt.Errorf("NAT IP %s is a private/reserved address", natIP)
	}

	// NAT IP 与 STUN 服务器相同则视为无效
	if remoteAddr != nil {
		remoteHost, _, err := net.SplitHostPort(remoteAddr.String())
		if err == nil {
			remoteIP := net.ParseIP(remoteHost)
			if remoteIP != nil && remoteIP.Equal(natIP) {
				return fmt.Errorf("NAT IP %s is the same as STUN server IP", natIP)
			}
		}
	}

	return nil
}

// GetPublicIPs 是 GetPublicIPsContext 的后台上下文便捷形态。
func GetPublicIPs(network, bind string, timeout time.Duration, natIPUniq bool, shPktCon net.PacketConn) ([]*STUNResult, error) {
	return GetPublicIPsContext(context.Background(), network, bind, timeout, natIPUniq, shPktCon)
}

// GetPublicIPsContext 向会话设置中的全部匹配协议的 STUN 服务器并发探测
// 公网出口：UDP 共享单一 PacketConn（shPktCon 可注入中继），TCP 逐服务器
// 拨号；natIPUniq 为真时按 NAT IP（不含端口）去重。超时未完成的服务器
// 以超时错误入列。
func GetPublicIPsContext(parentCtx context.Context, network, bind string, timeout time.Duration, natIPUniq bool, shPktCon net.PacketConn) ([]*STUNResult, error) {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel() // Ensure cancel is called to release context resources
	stunServers := SessionSettingsFromContext(ctx).STUNServers

	resultsChan := make(chan STUNResult, len(stunServers)) // Channel to collect results from goroutines
	var wg sync.WaitGroup                                  // WaitGroup to wait for all goroutines to finish

	netLower := strings.ToLower(network)
	isIPv6 := strings.HasSuffix(netLower, "6")
	netProto := "udp"
	var UDPDialer *netx.UDPSessionDialer
	if strings.HasPrefix(netLower, "tcp") {
		netProto = "tcp"
	} else {
		listenNetwork := "udp4"
		if isIPv6 {
			listenNetwork = "udp6"
		}
		localAddr, err := net.ResolveUDPAddr(listenNetwork, bind)
		if err != nil {
			return nil, err
		}
		basedUDPConn := shPktCon
		if basedUDPConn == nil {
			sharedUDPConn, err := net.ListenUDP(listenNetwork, localAddr)
			if err != nil {
				return nil, err
			}
			defer sharedUDPConn.Close()
			basedUDPConn = sharedUDPConn
		}

		logDiscard := termout.NewLog(io.Discard, "[UDPSession] ", log.LstdFlags|log.Lmsgprefix|log.Lshortfile)
		UDPDialer, err = netx.NewUDPSessionDialer(basedUDPConn, false, 4096, logDiscard)
		if err != nil {
			return nil, err
		}
		defer UDPDialer.Close()
	}

	resolveAddr := func(proto string) (string, net.Addr, error) {
		var network string
		if proto == "tcp" {
			network = "tcp4"
			if isIPv6 {
				network = "tcp6"
			}
			addr, err := net.ResolveTCPAddr(network, bind)
			return network, addr, err
		}
		network = "udp4"
		if isIPv6 {
			network = "udp6"
		}
		addr, err := net.ResolveUDPAddr(network, bind)
		return network, addr, err
	}

	resultNetwork := "udp4"
	if netProto == "tcp" {
		resultNetwork = "tcp4"
	}
	if isIPv6 {
		resultNetwork = strings.TrimSuffix(resultNetwork, "4") + "6"
	}
	pendingResults := make(map[int]struct{})

	for i, rawAddr := range stunServers {
		scheme := ""
		addr := rawAddr

		// 解析 STUN 服务器地址的 scheme 前缀
		if strings.HasPrefix(rawAddr, "udp://") {
			scheme = "udp"
			addr = strings.TrimPrefix(rawAddr, "udp://")
		} else if strings.HasPrefix(rawAddr, "tcp://") {
			scheme = "tcp"
			addr = strings.TrimPrefix(rawAddr, "tcp://")
		}

		// 跳过与目标协议不匹配的 STUN 服务器
		if scheme != "" && scheme != netProto {
			continue
		}

		pendingResults[i] = struct{}{}
		wg.Add(1)
		go func(index int, stunAddr string) {
			defer wg.Done()
			startedAt := time.Now()
			sendResult := func(result STUNResult) {
				result.Elapsed = time.Since(startedAt).Truncate(time.Millisecond)
				resultsChan <- result
			}

			// 上下文已取消则不再拨号
			if ctx.Err() != nil {
				return
			}
			var err error

			// 解析本地绑定地址（udp4/udp6/tcp4/tcp6）
			useNetwork, laddr, err := resolveAddr(netProto)
			if err != nil {
				//logSTUN("stun resolve local addr: %s://%s err: %v\n", useNetwork, stunAddr, err)
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("resolveAddr failed: %v", err)})
				return
			}
			var conn net.Conn
			dialer := &net.Dialer{LocalAddr: laddr}
			if strings.HasPrefix(useNetwork, "tcp") {
				dialer.Control = netx.ControlTCP
				if strings.Contains(stunAddr, "?") {
					conn, err = netx.DialRace(ctx, useNetwork, stunAddr, dialer.DialContext)
				} else {
					conn, err = dialer.DialContext(ctx, useNetwork, stunAddr)
				}
			} else {
				if strings.Contains(stunAddr, "?") {
					conn, err = netx.DialRace(ctx, useNetwork, stunAddr, UDPDialer.DialContext)
				} else {
					conn, err = UDPDialer.DialContext(ctx, useNetwork, stunAddr)
				}
			}

			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN dial failed: %v", err)})
				return
			}
			defer conn.Close() // 协程结束时关闭连接

			// TCP 连接设置 linger=0，关闭即释放端口
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				tcpConn.SetLinger(0)
			}

			client, err := stun.NewClient(conn, stun.WithRTO(120*time.Millisecond))
			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN NewClient failed: %v", err)})
				return
			}
			defer client.Close() // 协程结束时关闭客户端
			cancelCloseDone := make(chan struct{})
			stopCancelClose := context.AfterFunc(ctx, func() {
				_ = client.Close()
				close(cancelCloseDone)
			})
			defer func() {
				if !stopCancelClose() {
					<-cancelCloseDone
				}
			}()

			var xorAddr stun.XORMappedAddress
			var noneXorAddr stun.MappedAddress
			var callErr error

			req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)

			err = client.Do(req, func(e stun.Event) {
				if e.Error != nil {
					callErr = e.Error
				} else if err := xorAddr.GetFrom(e.Message); err != nil {
					// 尝试使用非 XOR-MAPPED-ADDRESS 获取地址（某些 STUN 服务器可能只返回 MAPPED-ADDRESS）
					if err2 := noneXorAddr.GetFrom(e.Message); err2 != nil {
						callErr = err
					} else {
						xorAddr.IP = noneXorAddr.IP
						xorAddr.Port = noneXorAddr.Port
					}
				}
			})

			if err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN Do failed: %v", err)})
				return
			}
			if callErr != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN response error: %v", callErr)})
				return
			}

			// 校验返回的 NAT IP：拒绝私有地址与 STUN 服务器自身 IP
			if err := validateNatIP(xorAddr.IP, conn.RemoteAddr()); err != nil {
				sendResult(STUNResult{Index: index, Network: useNetwork, Err: fmt.Errorf("STUN result invalid from %s: %v", stunAddr, err)})
				return
			}

			// 投递成功结果
			sendResult(STUNResult{
				Index:   index,
				Network: useNetwork,
				Local:   conn.LocalAddr().String(),
				Nat:     xorAddr.String(),
				Remote:  conn.RemoteAddr().String(),
				Err:     nil,
			})

		}(i, addr)

		// 不再需要 UDP SO_REUSEADDR 优化：未绑定固定端口，
		// 每次拨号各自拿到随机临时端口。
	}

	// 全部 worker 结束后关闭结果通道
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// --- 收集并过滤结果 ---
	collectedResults := make([]*STUNResult, 0)
	// 按 NAT IP（不含端口）去重登记
	uniqueNatIPs := make(map[string]bool)

	for {
		select {
		case <-ctx.Done():
			// 超时或取消：把未完成的服务器记为超时结果后返回
			for index := range pendingResults {
				collectedResults = append(collectedResults, &STUNResult{
					Index:   index,
					Network: resultNetwork,
					Elapsed: timeout.Truncate(time.Millisecond),
					Err:     ctx.Err(),
				})
			}
			// 排空通道，保证全部协程能结束（其 defer 得以执行）
			go func() {
				for range resultsChan {
					// 仅排空；连接/客户端的关闭由各协程的 defer 负责
				}
			}()
			if cause := context.Cause(parentCtx); cause != nil {
				return collectedResults, cause
			}
			if len(collectedResults) > 0 {
				return collectedResults, nil
			} else {
				return nil, ctx.Err() // Return collected results and the context error
			}

		case r, ok := <-resultsChan:
			if !ok {
				// 通道关闭，全部协程结束，返回收集到的去重结果
				if cause := context.Cause(parentCtx); cause != nil {
					return collectedResults, cause
				}
				return collectedResults, nil
			}
			delete(pendingResults, r.Index)

			if r.Err == nil {
				// 成功结果：按 NAT IP（不含端口）判断是否重复
				natIP, _, err := net.SplitHostPort(r.Nat)
				if err != nil {
					// 非标准 host:port 时按整串参与去重
					natIP = r.Nat
				}
				_, found := uniqueNatIPs[natIP]
				if !natIPUniq || !found {
					// 新的 NAT IP，收录
					uniqueNatIPs[natIP] = true
					collectedResults = append(collectedResults, &STUNResult{
						Index:   r.Index,
						Network: r.Network,
						Local:   r.Local,
						Nat:     r.Nat,
						Remote:  r.Remote,
						Elapsed: r.Elapsed,
						Err:     nil,
					})
				}
			} else {
				_, found := uniqueNatIPs[""]
				if !natIPUniq || !found {
					// 失败也生成一条结果（Nat 可能为空或缺损）
					collectedResults = append(collectedResults, &STUNResult{
						Index:   r.Index,
						Network: r.Network,
						Local:   r.Local,
						Nat:     r.Nat,
						Remote:  r.Remote,
						Elapsed: r.Elapsed,
						Err:     r.Err,
					})
				}
			}
		}
	}
}

// GetFreePort 尝试找到一个可同时绑定 TCP 和 UDP 的端口
func GetFreePort() (int, error) {
	const maxTry = 100

	for i := 0; i < maxTry; i++ {
		// 绑定 TCP 端口
		tcpListener, err := net.Listen("tcp", ":0")
		if err != nil {
			return 0, fmt.Errorf("TCP listen failed: %v", err)
		}

		// 获取系统分配的端口
		addr := tcpListener.Addr().(*net.TCPAddr)
		port := addr.Port

		// 尝试绑定相同端口的 UDP
		udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			tcpListener.Close()
			return 0, fmt.Errorf("ResolveUDPAddr failed: %v", err)
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err == nil {
			// 成功，关闭后返回端口
			udpConn.Close()
			tcpListener.Close()
			return port, nil
		}

		// UDP 绑定失败，关闭 TCP 后继续尝试
		tcpListener.Close()
	}

	return 0, fmt.Errorf("no free TCP/UDP ports available")
}

// GetNetworksPublicIPs 是 GetNetworksPublicIPsContext 的后台上下文便捷形态。
func GetNetworksPublicIPs(networkList []string, bind string, timeout time.Duration, shPktCon net.PacketConn) ([]*STUNResult, error) {
	return GetNetworksPublicIPsContext(context.Background(), networkList, bind, timeout, shPktCon)
}

// GetNetworksPublicIPsContext 对多个网络协议并发执行 GetPublicIPsContext
// 并合并结果；未指定 bind 时自动挑选 TCP/UDP 双可绑定的端口（多轮 UDP
// 探测各自换端口避免冲突）。
func GetNetworksPublicIPsContext(ctx context.Context, networkList []string, bind string, timeout time.Duration, shPktCon net.PacketConn) ([]*STUNResult, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	var wg sync.WaitGroup
	resultsChan := make(chan []*STUNResult, len(networkList))
	errorsChan := make(chan error, len(networkList))
	bindUnspecified := false
	if bind == "" {
		bindUnspecified = true
		port, err := GetFreePort()
		if err != nil {
			return nil, err
		}
		bind = fmt.Sprintf(":%d", port)
	} else if strings.HasSuffix(bind, ":0") {
		host, _, err := net.SplitHostPort(bind)
		if err != nil {
			return nil, fmt.Errorf("invalid bind address: %v", err)
		}
		port, err := GetFreePort()
		if err != nil {
			return nil, err
		}
		bind = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}

	udpAttemptNumber := 0
	for _, network := range networkList {
		bindAddrCandidate := bind
		if shPktCon != nil {
			if !strings.HasPrefix(network, "udp") {
				continue
			}
			// PacketConn 只支持 UDP
		} else {
			if udpAttemptNumber > 0 && bindUnspecified {
				//并发的时候，除非第一个的udp需要调整端口，
				//例如第一个GetPublicIPs(udp6，5555)成功接着GetPublicIPs(udp4, 5555)就无法绑定这个端口了
				port, err := GetFreePort()
				if err == nil {
					bindAddrCandidate = fmt.Sprintf(":%d", port)
				}
			}
		}
		if strings.HasPrefix(network, "udp") {
			udpAttemptNumber += 1
		}
		wg.Add(1)
		go func(network string) {
			defer wg.Done()
			results, err := GetPublicIPsContext(ctx, network, bindAddrCandidate, timeout, false, shPktCon)
			if err != nil {
				errorsChan <- fmt.Errorf("network %s: %v", network, err)
				return
			}
			resultsChan <- results
		}(network)
	}

	wg.Wait()
	close(resultsChan)
	close(errorsChan)

	// Collect and display results
	var allResults []*STUNResult
	for results := range resultsChan {
		allResults = append(allResults, results...)
	}
	if cause := context.Cause(ctx); cause != nil {
		return allResults, cause
	}

	if len(allResults) == 0 {
		return nil, fmt.Errorf("no public IP addresses found or all attempts failed")
	} else {
		return allResults, nil
	}
}

// AnalyzedStunResult 是 NAT 类型分析后的出口结论。
type AnalyzedStunResult struct {
	NATType string `json:"nattype"` // NAT 类型（easy/hard/symm）
	Network string `json:"network"`
	LAN     string `json:"lan"`
	NAT     string `json:"nat"`
}

// NatIPLocalKey 按（协议， 本地地址， NAT IP）分组的键：同一分组内比较
// NAT 端口一致性，判定 hard 与 symm。
type NatIPLocalKey struct {
	Network string
	Local   string
	NATIP   string // 仅 NAT 的 IP 部分
}

// succeededSTUNResults 统计成功结果数。
func succeededSTUNResults(allResults []*STUNResult) int {
	succeed := 0
	for _, r := range allResults {
		if r.Err != nil {
			continue // 只统计成功结果
		}
		succeed += 1
	}
	return succeed
}

// analyzeSTUNResults 把成功结果按（协议， 本地地址， NAT IP）分组分析
// NAT 类型：单结果按端口是否保形定 easy/hard；多结果端口一致为 easy 或
// hard（视保形与否），端口漂移为 symm。
func analyzeSTUNResults(allResults []*STUNResult) []*AnalyzedStunResult {
	// 按（协议， 本地地址， NAT IP）分组成功结果
	groupedByNetworkLocal := make(map[NatIPLocalKey][]*STUNResult)
	for _, r := range allResults {
		if r.Err != nil {
			continue // 只分析成功结果
		}
		natIP, _, _ := net.SplitHostPort(r.Nat)

		key := NatIPLocalKey{Network: r.Network, Local: r.Local, NATIP: natIP}
		groupedByNetworkLocal[key] = append(groupedByNetworkLocal[key], r)
	}

	var analyzedOutputs []*AnalyzedStunResult

	for key, results := range groupedByNetworkLocal {
		if len(results) == 0 {
			continue
		}
		_, lanPortStr, _ := net.SplitHostPort(key.Local)
		_, natPortStr, _ := net.SplitHostPort(results[0].Nat)
		seenPorts := make(map[string]struct{})

		for _, r := range results {
			_, portStr, _ := net.SplitHostPort(r.Nat)
			seenPorts[portStr] = struct{}{}
		}

		if len(results) == 1 {
			if lanPortStr == natPortStr {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "easy",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			} else {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "hard",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			}

		} else {
			if len(seenPorts) == 1 {
				if lanPortStr == natPortStr {
					analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
						NATType: "easy",
						Network: key.Network,
						LAN:     key.Local,
						NAT:     results[0].Nat,
					})
				} else {
					analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
						NATType: "hard",
						Network: key.Network,
						LAN:     key.Local,
						NAT:     results[0].Nat,
					})
				}
			} else {
				analyzedOutputs = append(analyzedOutputs, &AnalyzedStunResult{
					NATType: "symm",
					Network: key.Network,
					LAN:     key.Local,
					NAT:     results[0].Nat,
				})
			}
		}
	}

	return analyzedOutputs
}

// func logSTUN(format string, v ...interface{}) {
// 	now := time.Now()
// 	ts := now.Format("15:04:05.000")
// 	args := append([]interface{}{ts}, v...)
// 	fmt.Fprintf(os.Stderr, "[%s] [STUN] "+format+"\n", args...)
// }
