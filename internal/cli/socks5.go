package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// newSocks5Command 构造 `gonc socks5` 命令组：server / client 双形态。
func newSocks5Command() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "socks5",
		Short: "独立 SOCKS5 服务端与客户端",
		Long: `独立 SOCKS5 组网形态（不依赖 P2P 会话）。

server 在本地监听并对外提供 SOCKS5/HTTP 代理服务；
client 经指定的 SOCKS5 代理出网连接目标。
隧道内 SOCKS5（链路隧道）请用 gonc p2p --link。`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())
			}
			return cmd.Help()
		},
	}
	cmd.AddCommand(newSocks5ServerCommand())
	cmd.AddCommand(newSocks5ClientCommand())
	return cmd
}

// ─── socks5 server ───

// socks5ServerOptions 收集 socks5 server 子命令的旗标值。
type socks5ServerOptions struct {
	auth         string
	udp          bool
	bind         bool
	http         bool
	upstream     string
	outboundBind string
	serverIP     string
	acl          string
	tls          bool
	psk          string
	kcp          bool
}

// newSocks5ServerFlagSet 注册 server 旗标（翻译与命令共用）。
func newSocks5ServerFlagSet(o *socks5ServerOptions) *pflag.FlagSet {
	fs := pflag.NewFlagSet("socks5 server", pflag.ContinueOnError)

	fs.StringVar(&o.auth, "auth", "", "SOCKS5 用户名/密码鉴权（user:pass）")
	fs.SetAnnotation("auth", "group", []string{"service"})
	fs.BoolVar(&o.udp, "udp", false, "允许 UDP ASSOCIATE（UDP 应用与 DNS 经代理出网）")
	fs.SetAnnotation("udp", "group", []string{"service"})
	fs.BoolVar(&o.bind, "bind", false, "允许 SOCKS5 BIND 命令")
	fs.SetAnnotation("bind", "group", []string{"service"})
	fs.StringVar(&o.acl, "acl", "", "ACL 文件，约束出网目标")
	fs.SetAnnotation("acl", "group", []string{"service"})
	fs.StringVar(&o.upstream, "upstream", "", "上游代理链（仅 TCP CONNECT 转发），URL 格式逗号分隔")
	fs.SetAnnotation("upstream", "group", []string{"service"})
	fs.StringVar(&o.outboundBind, "outbound-bind", "", "出站连接的本地源地址，逗号分隔多个")
	fs.SetAnnotation("outbound-bind", "group", []string{"service"})
	fs.StringVar(&o.serverIP, "server-ip", "", "BIND/UDP ASSOCIATE 对外通告的服务器 IP")
	fs.SetAnnotation("server-ip", "group", []string{"service"})

	fs.BoolVar(&o.http, "http", false, "同时启用 HTTP 代理")
	fs.SetAnnotation("http", "group", []string{"listener"})
	fs.BoolVar(&o.tls, "tls", false, "监听连接启用 TLS 加密")
	fs.SetAnnotation("tls", "group", []string{"listener"})
	fs.StringVar(&o.psk, "psk", "", "预共享密钥（与 --tls 搭配防中间人）")
	fs.SetAnnotation("psk", "group", []string{"listener"})
	fs.BoolVar(&o.kcp, "kcp", false, "监听连接使用 KCP（UDP）加速")
	fs.SetAnnotation("kcp", "group", []string{"listener"})

	return fs
}

// quoteLegacyValue 按配置管线的命令行切分语法（misc.ParseCommandLine：
// 空白分隔、双引号包裹、反斜杠转义）引用值，使含空格/引号的值完整穿过。
func quoteLegacyValue(v string) string {
	if !strings.ContainsAny(v, " 	\"\\") {
		return v
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		if r == '"' || r == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// s5sArgs 把 server 旗标拼成 :s5s 内置应用的子参数串。
func (o *socks5ServerOptions) s5sArgs() string {
	var parts []string
	if o.auth != "" {
		parts = append(parts, "-auth", quoteLegacyValue(o.auth))
	}
	if o.udp {
		parts = append(parts, "-u")
	}
	if o.bind {
		parts = append(parts, "-b")
	}
	if o.http {
		parts = append(parts, "-http")
	}
	if o.upstream != "" {
		parts = append(parts, "-x", quoteLegacyValue(o.upstream))
	}
	if o.outboundBind != "" {
		parts = append(parts, "-local", quoteLegacyValue(o.outboundBind))
	}
	if o.serverIP != "" {
		parts = append(parts, "-server-ip", quoteLegacyValue(o.serverIP))
	}
	return strings.Join(parts, " ")
}

// legacyArgs 从已绑定的旗标选项构造配置管线的等价参数：
// `-e ":s5s …" -k -l <port>` 监听宿主旗标加传输层旗标。
func (o *socks5ServerOptions) legacyArgs(port string) []string {
	runApp := ":s5s"
	if s := o.s5sArgs(); s != "" {
		runApp = ":s5s " + s
	}
	out := []string{"-e", runApp, "-k", "-l"}
	if o.tls {
		out = append(out, "-tls")
	}
	if o.psk != "" {
		out = append(out, "-psk", o.psk)
	}
	if o.kcp {
		out = append(out, "-kcp")
	}
	if o.acl != "" {
		out = append(out, "-acl", o.acl)
	}
	// -l 是布尔旗标，端口作为末位位置参数（determineNetworkAndAddress 归位为监听端口）。
	return append(out, port)
}

// Socks5ServerLegacyArgs 把 server 子命令参数（含旗标）翻译为配置管线的等价参数。
func Socks5ServerLegacyArgs(args []string) ([]string, error) {
	var o socks5ServerOptions
	fs := newSocks5ServerFlagSet(&o)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return nil, fmt.Errorf("socks5 server requires exactly one <listen-port> argument (got %d)", len(rest))
	}
	return o.legacyArgs(rest[0]), nil
}

func newSocks5ServerCommand() *cobra.Command {
	var o socks5ServerOptions
	cmd := &cobra.Command{
		Use:   "server <listen-port>",
		Short: "启动独立 SOCKS5 服务端",
		Long: `在本地端口启动独立 SOCKS5 服务端，任何 SOCKS5 客户端可用你作出网口。

默认仅开放 CONNECT；--udp 开 UDP ASSOCIATE 与 DNS 转发，
--auth 启用用户名/密码鉴权，--acl 约束出网目标，
--upstream 把 TCP CONNECT 继续交给上游代理链。

示例：
  gonc socks5 server 1080                                  # 最简服务端
  gonc socks5 server 1080 --auth user:pass123456 --udp     # 鉴权 + UDP
  gonc socks5 server 1080 --tls --psk Str0ngK3yA           # 加密服务端
  gonc socks5 server 1080 --upstream socks5s://1.2.3.4:3080?psk=key1   # 上游代理链`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runViaLegacyArgs(cmd, o.legacyArgs(args[0]))
		},
	}
	cmd.Flags().AddFlagSet(newSocks5ServerFlagSet(&o))
	setGroupedUsage(cmd)
	return cmd
}

// ─── socks5 client ───

// socks5ClientOptions 收集 socks5 client 子命令的旗标值。
type socks5ClientOptions struct {
	proxy string
	tls   bool
	psk   string
	kcp   bool
}

// newSocks5ClientFlagSet 注册 client 旗标（翻译与命令共用）。
func newSocks5ClientFlagSet(o *socks5ClientOptions) *pflag.FlagSet {
	fs := pflag.NewFlagSet("socks5 client", pflag.ContinueOnError)
	fs.StringVar(&o.proxy, "proxy", "", "SOCKS5 代理地址：socks5://[user:pass@]host:port（加密代理用 socks5s://host:port?psk=key）")
	fs.SetAnnotation("proxy", "group", []string{"proxy"})
	fs.BoolVar(&o.tls, "tls", false, "到代理的连接启用 TLS")
	fs.SetAnnotation("tls", "group", []string{"proxy"})
	fs.StringVar(&o.psk, "psk", "", "预共享密钥（与 --tls 搭配）")
	fs.SetAnnotation("psk", "group", []string{"proxy"})
	fs.BoolVar(&o.kcp, "kcp", false, "到代理的连接使用 KCP（UDP）")
	fs.SetAnnotation("kcp", "group", []string{"proxy"})
	return fs
}

// legacyArgs 从已绑定的旗标选项构造配置管线的等价参数：
// `-x <proxy> [传输层旗标] <target-host> <target-port>`。
func (o *socks5ClientOptions) legacyArgs(host, port string) []string {
	out := []string{"-x", o.proxy}
	if o.tls {
		out = append(out, "-tls")
	}
	if o.psk != "" {
		out = append(out, "-psk", o.psk)
	}
	if o.kcp {
		out = append(out, "-kcp")
	}
	return append(out, host, port)
}

// Socks5ClientLegacyArgs 把 client 子命令参数（含旗标）翻译为配置管线的等价参数。
func Socks5ClientLegacyArgs(args []string) ([]string, error) {
	var o socks5ClientOptions
	fs := newSocks5ClientFlagSet(&o)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if o.proxy == "" {
		return nil, fmt.Errorf("socks5 client requires --proxy")
	}
	rest := fs.Args()
	if len(rest) != 2 {
		return nil, fmt.Errorf("socks5 client requires <target-host> <target-port> (got %d positional args)", len(rest))
	}
	return o.legacyArgs(rest[0], rest[1]), nil
}

func newSocks5ClientCommand() *cobra.Command {
	var o socks5ClientOptions
	cmd := &cobra.Command{
		Use:   "client --proxy <socks5-url> <target-host> <target-port>",
		Short: "经 SOCKS5 代理出网连接目标",
		Long: `以 SOCKS5 客户端形态经指定代理连接目标主机，stdio 与目标双向桥接。

代理地址格式：socks5://[user:pass@]host:port；
加密代理可用 socks5s://host:port?psk=key（或 --tls --psk）。

示例：
  gonc socks5 client --proxy socks5://user:pass@1.2.3.4:1080 example.com 443
  gonc socks5 client --proxy socks5s://1.2.3.4:1080?psk=Str0ngK3yA example.com 443`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if o.proxy == "" {
				return fmt.Errorf("socks5 client requires --proxy")
			}
			return runViaLegacyArgs(cmd, o.legacyArgs(args[0], args[1]))
		},
	}
	cmd.Flags().AddFlagSet(newSocks5ClientFlagSet(&o))
	_ = cmd.MarkFlagRequired("proxy")
	setGroupedUsage(cmd)
	return cmd
}
