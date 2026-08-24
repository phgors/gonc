package apps

// NAT 检测（nat-check）模块：独立子命令的领域实现。探测编排归 easyp2p
// （DetectNATAddressInfoContext），本模块拥有网络形态推导、报告结构体
// 与汇总呈现——结果自带服务器标识（STUNResult.Server），不再以 Index
// 回表调用方清单。

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

// natCheckReport 一次 NAT 检测的报告：原始探测结果与出口地址清单 +
// 汇总元数据；呈现由 renderNatCheckReport 纯函数完成，报告可裸测。
type natCheckReport struct {
	Servers   int   // 配置的 STUN 服务器总数（含协议不匹配被跳过者）
	Elapsed   time.Duration
	Results   []*easyp2p.STUNResult
	Addresses []easyp2p.PunchingAddressInfo
	Err       error
}

// ok 报告是否构成成功输出（有应答且有出口地址）。
func (rep *natCheckReport) ok() bool {
	return len(rep.Results) > 0 && len(rep.Addresses) > 0
}

// detectNatCheckReport 执行全部出口的 STUN 探测并汇总报告。
func detectNatCheckReport(ctx context.Context, networks []string, bind string, servers int) *natCheckReport {
	start := time.Now()
	addresses, results, err := easyp2p.DetectNATAddressInfoContext(ctx, networks, bind, nil, io.Discard)
	return &natCheckReport{
		Servers:   servers,
		Elapsed:   time.Since(start).Truncate(time.Millisecond),
		Results:   results,
		Addresses: addresses,
		Err:       err,
	}
}

// renderNatCheckReport 把报告渲染为逐行文本（纯函数；先失败行后成功行、
// 再汇总与出口地址清单，格式与旧 runNATChecker 输出逐行一致）。
func renderNatCheckReport(rep *natCheckReport) []string {
	var lines []string
	for _, r := range rep.Results {
		if r.Err != nil {
			lines = append(lines, fmt.Sprintf("%s://%s\t(failed, elapsed %s)", r.Network, r.Server, r.Elapsed))
		}
	}
	succeeded := 0
	for _, r := range rep.Results {
		if r.Err == nil {
			succeeded++
			lines = append(lines, fmt.Sprintf("%s://%s\t(elapsed %s)", r.Network, r.Server, r.Elapsed))
			lines = append(lines, fmt.Sprintf("    %s -> %s -> %s", r.Local, r.Nat, r.Remote))
		}
	}

	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("NAT Summary (%d STUN servers, %d answers, elapsed %s)", rep.Servers, succeeded, rep.Elapsed))
	lines = append(lines, "-----------")
	for _, info := range rep.Addresses {
		if info.Lan == info.Nat {
			lines = append(lines, fmt.Sprintf("%-5s: %s (%s)", info.Network, info.Nat, info.NatType))
		} else {
			lines = append(lines, fmt.Sprintf("%-5s: LAN=%s | NAT=%s (%s)", info.Network, info.Lan, info.Nat, info.NatType))
		}
	}
	return lines
}

// runNATChecker 执行 NAT 检测：全部出口 STUN 探测并汇总公网映射与
// NAT 类型。
func runNATChecker(console net.Conn, ncconfig *AppNetcatConfig) int {
	network := "any"
	if ncconfig.udpProtocol {
		network = "udp"
	}
	if ncconfig.useIPv4 {
		network += "4"
	} else if ncconfig.useIPv6 {
		network += "6"
	}
	networksToTryStun, err := easyp2p.NetworksForStun(network)
	if err != nil {
		ncconfig.Logger.Printf("failed: %v\n", err)
		return 1
	}

	ncconfig.Logger.Printf("STUN Results (Local -> NAT -> STUNServer)\n")
	ncconfig.Logger.Printf("-----------\n")

	rep := detectNatCheckReport(ncconfig.ctx, networksToTryStun, ncconfig.localbind, len(ncconfig.stunServers))
	if rep.ok() {
		for _, line := range renderNatCheckReport(rep) {
			ncconfig.Logger.Printf("%s\n", line)
		}
		return 0
	}
	if rep.Err != nil {
		ncconfig.Logger.Printf("failed after %s: %v\n", rep.Elapsed, rep.Err)
	} else {
		ncconfig.Logger.Printf("failed after %s\n", rep.Elapsed)
	}
	return 1
}
