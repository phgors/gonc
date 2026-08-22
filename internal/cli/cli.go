// Package cli 承载 gonc 的 cobra 子命令树。
//
// 扩张阶段（07-08 号票）：旧 flag 入口与子命令并存——
// 首个参数是已知子命令时走 cobra，否则原样交给旧入口；
// 收缩阶段（09 号票）删除旧入口后，本分派退化为纯 cobra。
package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/misc"
)

// Execute 是 gonc 的总入口：子命令走 cobra 命令树，其余参数走旧 flag 入口。
func Execute(args []string) int {
	misc.EnableVirtualTerminal()

	if len(args) > 0 && isSubcommand(args[0]) {
		root := NewRootCommand()
		root.SetArgs(args)
		// 错误信息与用法由本函数统一呈现，避免 cobra 重复输出。
		root.SilenceUsage = true
		root.SilenceErrors = true
		if err := root.Execute(); err != nil {
			if code, ok := apps.AppExitCode(err); ok {
				return code
			}
			fmt.Fprintf(root.ErrOrStderr(), "Error: %v\n", err)
			return 1
		}
		return 0
	}

	// 扩张阶段：旧 flag 入口不受影响（09 号票退役）。
	return apps.App_Netcat_main(&misc.ConsoleIO{}, args)
}

// runViaLegacyArgs 是子命令共用的执行路径：翻译为旧旗标后经同一解析与执行管线。
func runViaLegacyArgs(cmd *cobra.Command, legacy []string) error {
	config, err := apps.AppNetcatConfigByArgs(cmd.ErrOrStderr(), "gonc", legacy)
	if err != nil {
		return err
	}
	console := &misc.ConsoleIO{}
	return &apps.AppExitError{Code: apps.RunParsed(console, config)}
}

func isSubcommand(first string) bool {
	switch first {
	case "p2p", "socks5", "nat-check":
		return true
	}
	return false
}

// NewRootCommand 构造 gonc 根命令。根命令本身不定义旗标；
// 无子命令参数时打印帮助并提示旧入口仍可用（扩张阶段）。
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "gonc",
		Short: "具备 NAT 穿透的 P2P 会话与 SOCKS5 组网工具",
		Long: `gonc：具备 NAT 穿透的点对点连接与 SOCKS5 组网工具。

以会话密钥相认的双方直连（必要时中继），并在其上承载隧道化的 SOCKS5 代理。`,
	}
	root.AddCommand(newP2PCommand())
	root.AddCommand(newSocks5Command())
	root.AddCommand(newNatCheckCommand())
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
		}
		return cmd.Help()
	}
	return root
}

// setGroupedUsage 让子命令的帮助按 group 注解分组渲染旗标，
// 未注解的旗标归入「其它:」组。
func setGroupedUsage(cmd *cobra.Command) {
	cmd.SetUsageFunc(func(c *cobra.Command) error {
		var b strings.Builder
		fmt.Fprintf(&b, "Usage:\n  %s\n\n", c.UseLine())
		grouped := groupFlagsByAnnotation(c.LocalFlags())
		for _, group := range grouped {
			fmt.Fprintf(&b, "%s\n%s", group.title, group.usage)
		}
		if c.HasAvailableSubCommands() {
			fmt.Fprintf(&b, "Available Commands:\n")
			for _, sub := range c.Commands() {
				if sub.IsAvailableCommand() {
					fmt.Fprintf(&b, "  %-12s %s\n", sub.Name(), sub.Short)
				}
			}
			fmt.Fprintf(&b, "\nUse \"%s [command] --help\" for more help.\n", c.CommandPath())
		}
		fmt.Fprint(c.OutOrStderr(), b.String())
		return nil
	})
}

type flagGroup struct {
	title string
	usage string
}

// flagGroupOrder 定义组标题的展示顺序；未注解分组的旗标归入「其它」并置于最后。
var flagGroupOrder = []string{
	"会合与发现:", "加密与传输:", "链路隧道:", "状态与输出:",
	"服务能力:", "监听与加密:", "代理:", "探测:",
}

// groupFlagTitles 把注解里的组名映射为展示标题。
var groupFlagTitles = map[string]string{
	"rendezvous": "会合与发现:",
	"crypto":     "加密与传输:",
	"tunnel":     "链路隧道:",
	"status":     "状态与输出:",
	"service":    "服务能力:",
	"listener":   "监听与加密:",
	"proxy":      "代理:",
	"probe":      "探测:",
}

// groupFlagsByAnnotation 按旗标的 group 注解聚合渲染；组间按 flagGroupOrder
// 排序，组内按 pflag 的字母序，未分组的旗标（如 --help）归入「其它」。
func groupFlagsByAnnotation(fs *pflag.FlagSet) []flagGroup {
	const unknownTitle = "其它:"
	byTitle := map[string][]string{}

	fs.VisitAll(func(f *pflag.Flag) {
		title := unknownTitle
		if g, ok := f.Annotations["group"]; ok && len(g) > 0 {
			if t, ok := groupFlagTitles[g[0]]; ok {
				title = t
			}
		}
		byTitle[title] = append(byTitle[title], formatFlag(f))
	})

	titles := append([]string{}, flagGroupOrder...)
	if len(byTitle[unknownTitle]) > 0 {
		titles = append(titles, unknownTitle)
	}
	groups := make([]flagGroup, 0, len(titles))
	for _, title := range titles {
		if len(byTitle[title]) == 0 {
			continue
		}
		groups = append(groups, flagGroup{title: title, usage: strings.Join(byTitle[title], "")})
	}
	return groups
}

// formatFlag 渲染单条旗标，格式与 pflag 默认 FlagUsages 对齐。
func formatFlag(f *pflag.Flag) string {
	name := "--" + f.Name
	if f.Shorthand != "" {
		name = "-" + f.Shorthand + ", " + name
	}
	if f.Value.Type() != "bool" {
		name += " " + f.Value.Type()
	}
	def := ""
	if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" && !strings.Contains(f.DefValue, ",") {
		def = fmt.Sprintf(" (default %q)", f.DefValue)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  %-28s %s%s\n", name, f.Usage, def)
	return b.String()
}
