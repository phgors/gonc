package cli

import (
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

// p2pOptions 收集 p2p 子命令的旗标值。
type p2pOptions struct {
	wait, hello   bool   // 会合形态：等待对端 / 发起前打招呼
	relay         string // SOCKS5 中继
	relayFallback string // 中继回退：穿透失败后才经此 SOCKS5 转发
	stun          string // STUN 服务器列表
	broker        string // MQTT broker（信令）服务器列表
	local         string // 本地出口绑定的纯 ip（多宿主机选网卡；固定端口不受支持）
	linkagentConc int    // linkagent 同时接纳的对端数上限
	plain         bool   // 不启用默认加密
	tls           bool   // 显式启用 TLS（UDP 下为 DTLS）
	ss            bool   // shadow stream：轻量低特征加密传输
	kcp           bool   // KCP（UDP 加速）传输
	udp           bool   // UDP 传输
	acl           string // ACL 文件，约束隧道内 SOCKS5 的出网行为
	link          string // 链路隧道：本地 SOCKS5 入口
	linkagent     bool   // 链路隧道的常驻端：接受对端多路复用流作为其出口
	reportURL     string // P2P 状态上报 API
	qr            bool   // 在终端打印会话密钥二维码
	progress      bool   // 显示传输进度
	quiet         bool   // 减少日志输出
	ipv4, ipv6    bool   // 仅使用 IPv4 / IPv6
}

// newP2PFlagSet 注册 p2p 旗标。
func newP2PFlagSet(o *p2pOptions) *pflag.FlagSet {
	fs := pflag.NewFlagSet("p2p", pflag.ContinueOnError)

	fs.BoolVarP(&o.wait, "wait", "W", false, "会合形态：等待对端 hello 再发起连接（原 -mqtt-wait）")
	fs.SetAnnotation("wait", "group", []string{"rendezvous"})
	fs.BoolVarP(&o.hello, "hello", "H", false, "会合形态：发起前先向对端打招呼（原 -mqtt-hello）")
	fs.SetAnnotation("hello", "group", []string{"rendezvous"})
	fs.StringVar(&o.relay, "relay", "", "SOCKS5 中继（原 -x），格式 socks5://[user:pass@]host:port")
	fs.SetAnnotation("relay", "group", []string{"rendezvous"})
	fs.StringVar(&o.relayFallback, "relay-fallback", "", "中继回退（原 -x2）：穿透失败后才经此 SOCKS5 转发")
	fs.SetAnnotation("relay-fallback", "group", []string{"rendezvous"})
	fs.StringVar(&o.stun, "stun", strings.Join(easyp2p.DefaultSessionSettings().STUNServers, ","), "STUN 服务器列表，逗号分隔、'@文件' 或 URL（每行一个）")
	fs.SetAnnotation("stun", "group", []string{"rendezvous"})
	fs.StringVar(&o.broker, "broker", strings.Join(easyp2p.DefaultSessionSettings().MQTTBrokerServers, ","), "MQTT broker（信令）服务器列表")
	fs.SetAnnotation("broker", "group", []string{"rendezvous"})
	fs.StringVar(&o.local, "local", "", "本地出口绑定的纯 ip（多宿主机选网卡；并行接纳下固定端口不受支持）")
	fs.SetAnnotation("local", "group", []string{"rendezvous"})
	fs.IntVar(&o.linkagentConc, "linkagent-concurrency", 16, "linkagent 同时接纳的对端数上限（超限的接入由对端自动重试）")
	fs.SetAnnotation("linkagent-concurrency", "group", []string{"rendezvous"})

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

// newP2PCommand 构造 `gonc p2p <session-key>` 子命令。
func newP2PCommand() *cobra.Command {
	var o p2pOptions
	cmd := &cobra.Command{
		Use:   "p2p <session-key>",
		Short: "以会话密钥与对端建立 P2P 会话",
		Long: `以会话密钥与对端建立 P2P 会话。

双方使用同一会话密钥相认，自动经信令交换地址并穿透 NAT；
同网段时自动直拨私网地址直连，穿透失败可经中继回退。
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
  gonc p2p @psk.txt --relay-fallback socks5://1.2.3.4:1080   # 穿透失败走中继`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := apps.P2POptions{
				SessionKey:           args[0],
				Wait:                 o.wait,
				Hello:                o.hello,
				Relay:                o.relay,
				RelayFallback:        o.relayFallback,
				LocalBind:            o.local,
				Plain:                o.plain,
				TLS:                  o.tls,
				ShadowStream:         o.ss,
				KCP:                  o.kcp,
				UDP:                  o.udp,
				IPv4:                 o.ipv4,
				IPv6:                 o.ipv6,
				ACLFile:              o.acl,
				Link:                 o.link,
				LinkAgent:            o.linkagent,
				LinkagentConcurrency: o.linkagentConc,
				ReportURL:            o.reportURL,
				ShowQRCode:           o.qr,
				Progress:             o.progress,
				Quiet:                o.quiet,
			}
			// 服务器清单只在用户显式给出时传递（含显式置空），
			// 未给即用库默认清单。
			if cmd.Flags().Changed("stun") {
				opts.STUNServers = &o.stun
			}
			if cmd.Flags().Changed("broker") {
				opts.MQTTBrokers = &o.broker
			}
			config, err := apps.NewP2PConfig(cmd.ErrOrStderr(), opts)
			return runConfigured(config, err)
		},
	}
	cmd.Flags().AddFlagSet(newP2PFlagSet(&o))
	setGroupedUsage(cmd)
	return cmd
}
