package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

// natCheckOptions 收集 nat-check 子命令的旗标值。
type natCheckOptions struct {
	stun  string // STUN 服务器列表，默认取 easyp2p 内置清单
	udp   bool   // 仅探测 UDP 出口（默认探测全部）
	ipv4  bool   // 仅 IPv4
	ipv6  bool   // 仅 IPv6
	local string // 指定出口网卡/本地绑定 ip:port（默认遍历全部出口）
}

// newNatCheckFlagSet 注册 nat-check 旗标（命令绑定与帮助共用）。
func newNatCheckFlagSet(o *natCheckOptions) *pflag.FlagSet {
	fs := pflag.NewFlagSet("nat-check", pflag.ContinueOnError)

	fs.StringVar(&o.stun, "stun", strings.Join(easyp2p.DefaultSessionSettings().STUNServers, ","), "STUN 服务器列表，逗号分隔、'@文件' 或 URL")
	fs.SetAnnotation("stun", "group", []string{"probe"})
	fs.BoolVar(&o.udp, "udp", false, "探测 UDP 出口（默认探测全部）")
	fs.SetAnnotation("udp", "group", []string{"probe"})
	fs.BoolVar(&o.ipv4, "ipv4", false, "仅 IPv4")
	fs.SetAnnotation("ipv4", "group", []string{"probe"})
	fs.BoolVar(&o.ipv6, "ipv6", false, "仅 IPv6")
	fs.SetAnnotation("ipv6", "group", []string{"probe"})
	fs.StringVar(&o.local, "local", "", "指定出口网卡/本地绑定 ip:port")
	fs.SetAnnotation("local", "group", []string{"probe"})
	return fs
}

// newNatCheckCommand 构造 `gonc nat-check` 子命令：STUN 探测公网映射与
// NAT 类型，不建立会话。
func newNatCheckCommand() *cobra.Command {
	var o natCheckOptions
	cmd := &cobra.Command{
		Use:   "nat-check",
		Short: "探测各网卡出口的公网映射与 NAT 类型",
		Long: `用 STUN 探测各网络出口的公网映射与 NAT 类型，不建立会话。

连通失败时先分清是哪侧网络的问题。默认遍历全部网卡出口，
--local 可指定单卡，--stun 自定义探测服务器列表。

示例：
  gonc nat-check                          # 全部出口
  gonc nat-check --local 192.168.1.5:0    # 指定网卡
  gonc nat-check --stun stun.a,stun.b     # 自定义 STUN 列表`,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := apps.NatCheckOptions{
				UDP:       o.udp,
				IPv4:      o.ipv4,
				IPv6:      o.ipv6,
				LocalBind: o.local,
			}
			// 服务器清单只在用户显式给出时传递（含显式置空），
			// 未给即用库默认清单。
			if cmd.Flags().Changed("stun") {
				opts.STUNServers = &o.stun
			}
			config, err := apps.NewNatCheckConfig(cmd.ErrOrStderr(), opts)
			return runConfigured(cmd, config, err)
		},
	}
	cmd.Flags().AddFlagSet(newNatCheckFlagSet(&o))
	setGroupedUsage(cmd)
	return cmd
}
