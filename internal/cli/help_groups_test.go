package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// collectLeafCommands 深度遍历命令树的叶子命令。
func collectLeafCommands(cmds []*cobra.Command, out *[]*cobra.Command) {
	for _, c := range cmds {
		if len(c.Commands()) == 0 {
			*out = append(*out, c)
			continue
		}
		collectLeafCommands(c.Commands(), out)
	}
}

// TestSubcommandFlagsAllGrouped 验证每个叶子子命令的旗标都有 group 注解
// （--help 除外）：注解名写错会静默落入「其它」组，此测试兜底。
func TestSubcommandFlagsAllGrouped(t *testing.T) {
	var leaves []*cobra.Command
	collectLeafCommands(NewRootCommand().Commands(), &leaves)
	if len(leaves) < 3 {
		t.Fatalf("expected at least 3 leaf subcommands, got %d", len(leaves))
	}
	for _, c := range leaves {
		c.NonInheritedFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name == "help" {
				return
			}
			g, ok := f.Annotations["group"]
			if !ok || len(g) == 0 {
				t.Errorf("%s: flag --%s has no group annotation", c.Name(), f.Name)
			} else if _, known := groupFlagTitles[g[0]]; !known {
				t.Errorf("%s: flag --%s has unknown group %q", c.Name(), f.Name, g[0])
			}
		})
	}
}

// TestHelpExamplesPresent 验证每个叶子子命令的 Long 帮助含示例段落。
func TestHelpExamplesPresent(t *testing.T) {
	var leaves []*cobra.Command
	collectLeafCommands(NewRootCommand().Commands(), &leaves)
	for _, c := range leaves {
		if !strings.Contains(c.Long, "示例") {
			t.Errorf("%s: help Long lacks examples", c.Name())
		}
	}
}

// TestFlagGroupOrderCoversTitles 验证分组标题映射与展示顺序一致：
// 映射里有而顺序里没有的组会被帮助渲染静默丢弃。
func TestFlagGroupOrderCoversTitles(t *testing.T) {
	titles := map[string]bool{} // 所有注解组名映射到的标题
	for _, title := range groupFlagTitles {
		titles[title] = true
	}
	ordered := map[string]bool{}
	for _, title := range flagGroupOrder {
		ordered[title] = true
		if !titles[title] {
			t.Errorf("flagGroupOrder title %q is not produced by any annotation group", title)
		}
	}
	for title := range titles {
		if !ordered[title] {
			t.Errorf("group title %q missing from flagGroupOrder; its flags would be hidden from help", title)
		}
	}
}
