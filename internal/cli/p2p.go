package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/misc"
)

// p2pOptions 收集 p2p 子命令的旗标值。
type p2pOptions struct {
	lan           bool
	lanPassive    bool
	p2pWithLan    bool
	wait, hello   bool
	relay         string
	relayFallback string
	stun          string
	broker        string
	local         string
	plain         bool
	tls           bool
	ss            bool
	kcp           bool
	udp           bool
	acl           string
	link          string
	linkagent     bool
	reportURL     string
	qr            bool
	progress      bool
	quiet         bool
	ipv4, ipv6    bool
}

// newP2PFlagSet 注册 p2p 旗标；flagset 同时供翻译函数与 cobra 命令使用。
func newP2PFlagSet(o *p2pOptions) *pflag.FlagSet {
	fs := pflag.NewFlagSet("p2p", pflag.ContinueOnError)

	fs.BoolVar(&o.lan, "lan", false, "LAN 发现：同网段组播握手直连，不经信令与穿透")
	fs.SetAnnotation("lan", "group", []string{"rendezvous"})
	fs.BoolVar(&o.lanPassive, "lan-passive", false, "低频 LAN 发现模式，适合长期在线的应答端（隐含 --lan）")
	fs.SetAnnotation("lan-passive", "group", []string{"rendezvous"})
	fs.BoolVar(&o.p2pWithLan, "p2p-with-lan", false, "常规 P2P 与 LAN 发现并发竞速")
	fs.SetAnnotation("p2p-with-lan", "group", []string{"rendezvous"})
	fs.BoolVarP(&o.wait, "wait", "W", false, "会合形态：等待对端 hello 再发起连接（原 -mqtt-wait）")
	fs.SetAnnotation("wait", "group", []string{"rendezvous"})
	fs.BoolVarP(&o.hello, "hello", "H", false, "会合形态：发起前先向对端打招呼（原 -mqtt-hello）")
	fs.SetAnnotation("hello", "group", []string{"rendezvous"})
	fs.StringVar(&o.relay, "relay", "", "SOCKS5 中继（原 -x），格式 socks5://[user:pass@]host:port")
	fs.SetAnnotation("relay", "group", []string{"rendezvous"})
	fs.StringVar(&o.relayFallback, "relay-fallback", "", "中继回退（原 -x2）：穿透失败后才经此 SOCKS5 转发")
	fs.SetAnnotation("relay-fallback", "group", []string{"rendezvous"})
	fs.StringVar(&o.stun, "stun", strings.Join(easyp2p.STUNServers, ","), "STUN 服务器列表，逗号分隔、'@文件' 或 URL（每行一个）")
	fs.SetAnnotation("stun", "group", []string{"rendezvous"})
	fs.StringVar(&o.broker, "broker", strings.Join(easyp2p.MQTTBrokerServers, ","), "MQTT broker（信令）服务器列表")
	fs.SetAnnotation("broker", "group", []string{"rendezvous"})
	fs.StringVar(&o.local, "local", "", "本地出口绑定 ip:port")
	fs.SetAnnotation("local", "group", []string{"rendezvous"})

	fs.BoolVar(&o.plain, "plain", false, "不启用默认加密（默认 P2P 会话自动叠加 TLS 与密钥）")
	fs.SetAnnotation("plain", "group", []string{"crypto"})
	fs.BoolVar(&o.tls, "tls", false, "显式启用 TLS（默认已启用；UDP 下推导为 DTLS）")
	fs.SetAnnotation("tls", "group", []string{"crypto"})
	fs.BoolVar(&o.ss, "ss", false, "shadow stream：轻量低特征加密传输")
	fs.SetAnnotation("ss", "group", []string{"crypto"})
	fs.BoolVar(&o.kcp, "kcp", false, "KCP（UDP 加速）传输，UDP 场景的默认加速层")
	fs.SetAnnotation("kcp", "group", []string{"crypto"})
	fs.BoolVarP(&o.udp, "udp", "u", false, "UDP 传输（P2P 默认启用 KCP+TLS 时即走 UDP）")
	fs.SetAnnotation("udp", "group", []string{"crypto"})
	fs.StringVar(&o.acl, "acl", "", "ACL 文件，约束隧道内 SOCKS5 的出网行为")
	fs.SetAnnotation("acl", "group", []string{"crypto"})
	fs.BoolVar(&o.ipv4, "ipv4", false, "仅使用 IPv4")
	fs.SetAnnotation("ipv4", "group", []string{"crypto"})
	fs.BoolVar(&o.ipv6, "ipv6", false, "仅使用 IPv6")
	fs.SetAnnotation("ipv6", "group", []string{"crypto"})

	fs.StringVar(&o.link, "link", "", "链路隧道：本地 SOCKS5 入口，如 \"1080\"（本地端口）或 \"L;R\" 或 s5:// 形态")
	fs.SetAnnotation("link", "group", []string{"tunnel"})
	fs.BoolVar(&o.linkagent, "linkagent", false, "链路隧道的常驻端：接受对端多路复用流作为其出口")
	fs.SetAnnotation("linkagent", "group", []string{"tunnel"})

	fs.StringVar(&o.reportURL, "report-url", "", "P2P 状态上报 API")
	fs.SetAnnotation("report-url", "group", []string{"status"})
	fs.BoolVar(&o.qr, "qr", false, "在终端打印会话密钥二维码")
	fs.SetAnnotation("qr", "group", []string{"status"})
	fs.BoolVarP(&o.progress, "progress", "P", false, "显示传输进度")
	fs.SetAnnotation("progress", "group", []string{"status"})
	fs.BoolVarP(&o.quiet, "quiet", "q", false, "减少日志输出")
	fs.SetAnnotation("quiet", "group", []string{"status"})

	return fs
}

// P2PLegacyArgs 把 p2p 子命令参数（不含子命令名）翻译为旧 flag 入口的等价参数。
// 扩张阶段的等价性契约：同一路径（apps.AppNetcatConfigByArgs）保证行为一致。
func P2PLegacyArgs(args []string) ([]string, error) {
	var o p2pOptions
	fs := newP2PFlagSet(&o)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return nil, fmt.Errorf("p2p requires exactly one <session-key> argument (got %d)", len(rest))
	}
	return o.legacyArgs(fs, rest[0]), nil
}

// legacyArgs 产出旧 flag 参数切片；fs 用于判断带非空默认值的旗标是否被用户显式设置。
func (o *p2pOptions) legacyArgs(fs *pflag.FlagSet, sessionKey string) []string {
	out := []string{"-p2p", sessionKey}
	addB := func(cond bool, flag string) {
		if cond {
			out = append(out, flag)
		}
	}
	addS := func(val, flag string) {
		if val != "" {
			out = append(out, flag, val)
		}
	}
	// 带非空默认值的列表旗标：只在用户显式设置时传递（含显式置空），
	// 与旧入口"未给即用默认列表"的语义一致。
	addChanged := func(name, flag string) {
		if fs.Changed(name) {
			out = append(out, flag, fs.Lookup(name).Value.String())
		}
	}

	addB(o.wait, "-mqtt-wait")
	addB(o.hello, "-mqtt-hello")
	addB(o.lan, "-lan")
	addB(o.p2pWithLan, "-p2p-with-lan")
	addB(o.lanPassive, "-lan-passive")
	addS(o.relay, "-x")
	addS(o.relayFallback, "-x2")
	addChanged("stun", "-stunsrv")
	addChanged("broker", "-mqttsrv")
	addS(o.local, "-local")

	addB(o.plain, "-plain")
	addB(o.tls, "-tls")
	addB(o.ss, "-ss")
	addB(o.kcp, "-kcp")
	addB(o.udp, "-u")
	addB(o.ipv4, "-4")
	addB(o.ipv6, "-6")
	addS(o.acl, "-acl")

	addS(o.link, "-link")
	addB(o.linkagent, "-linkagent")

	addS(o.reportURL, "-p2p-report-url")
	addB(o.qr, "-qr")
	addB(o.progress, "-P")
	if o.quiet {
		out = append(out, "-v=false")
	}
	return out
}

// newP2PCommand 构造 `gonc p2p <session-key>` 子命令。
func newP2PCommand() *cobra.Command {
	var o p2pOptions
	cmd := &cobra.Command{
		Use:   "p2p <session-key>",
		Short: "以会话密钥与对端建立 P2P 会话",
		Long: `以会话密钥与对端建立 P2P 会话。

双方使用同一会话密钥相认，自动经信令交换地址并穿透 NAT；
同网段时自动走 LAN 发现直连，穿透失败可经中继回退。
不带 --plain 时默认叠加 TLS（UDP 场景叠加 KCP+DTLS）。

session-key 支持：
  <key>      直接指定会话密钥
  @<file>    从文件读入
  .          生成随机强密钥并打印

示例：
  gonc p2p my-secret-key                 # 双方同跑即互连
  gonc p2p @psk.txt --link 1080          # 本地 1080 开 SOCKS5 入口（链路隧道）
  gonc p2p @psk.txt --linkagent          # 常驻端：作对端出口
  gonc p2p @psk.txt --wait               # 一侧等待、一侧发起（会合形态）
  gonc p2p @psk.txt --relay-fallback socks5://1.2.3.4:1080   # 穿透失败走中继
  gonc p2p @psk.txt --lan                # 同网段直连`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			legacy := o.legacyArgs(cmd.Flags(), args[0])
			config, err := apps.AppNetcatConfigByArgs(cmd.ErrOrStderr(), "gonc", legacy)
			if err != nil {
				return err
			}
			console := &misc.ConsoleIO{}
			return &apps.AppExitError{Code: apps.RunParsed(console, config)}
		},
	}
	cmd.Flags().AddFlagSet(newP2PFlagSet(&o))
	setGroupedUsage(cmd)
	return cmd
}
