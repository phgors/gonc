package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

// natCheckOptions 收集 nat-check 子命令的旗标值。
type natCheckOptions struct {
	stun  string
	udp   bool
	ipv4  bool
	ipv6  bool
	local string
}

// newNatCheckFlagSet 注册 nat-check 旗标（翻译与命令共用）。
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

// legacyArgs 从已绑定的旗标选项构造配置管线的等价参数。
func (o *natCheckOptions) legacyArgs(fs *pflag.FlagSet) []string {
	out := []string{"-nat-checker"}
	if fs.Changed("stun") {
		out = append(out, "-stunsrv", fs.Lookup("stun").Value.String())
	}
	if o.udp {
		out = append(out, "-u")
	}
	if o.ipv4 {
		out = append(out, "-4")
	}
	if o.ipv6 {
		out = append(out, "-6")
	}
	if o.local != "" {
		out = append(out, "-local", o.local)
	}
	return out
}

// NatCheckLegacyArgs 把 nat-check 子命令参数翻译为配置管线的等价参数。
func NatCheckLegacyArgs(args []string) ([]string, error) {
	var o natCheckOptions
	fs := newNatCheckFlagSet(&o)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return o.legacyArgs(fs), nil
}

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
			return runViaLegacyArgs(cmd, o.legacyArgs(cmd.Flags()))
		},
	}
	cmd.Flags().AddFlagSet(newNatCheckFlagSet(&o))
	setGroupedUsage(cmd)
	return cmd
}
