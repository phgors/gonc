package apps

// 结构化构造器：子命令旗标直接绑定的配置组装入口。派生逻辑（keep-open 推导、
// 网络/密码套件决策、冲突检查、日志形态）从旗标解析器内部搬到此处的明面上，
// 成为可表驱动测试的纯输入输出。cli 只做绑定与调用。

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// constructorArgv0 是构造会话的日志前缀名（与 CLI 入口一致）。
const constructorArgv0 = "gonc"

// newSessionConfig 构造会话配置基底：可切换日志与每会话默认值
// （EC 证书协商与服务器列表的默认与旧旗标默认一致）。
func newSessionConfig(logWriter io.Writer) *AppNetcatConfig {
	var swriter *termout.SwitchableWriter
	if sw, ok := logWriter.(*termout.SwitchableWriter); ok {
		// 复用，不再包一层
		swriter = sw
	} else {
		swriter = termout.NewSwitchableWriter(logWriter, true)
	}
	return &AppNetcatConfig{
		LogWriter:           swriter,
		Logger:              log.New(swriter, "", 0),
		ctx:                 context.Background(),
		muxEngine:           DefaultMuxEngine,
		muxKeepAliveTimeout: DefaultVarMuxKeepAliveTimeout,
		tlsECCertEnabled:    true,
		stunSrv:             strings.Join(easyp2p.DefaultSessionSettings().STUNServers, ","),
		mqttServers:         strings.Join(easyp2p.DefaultSessionSettings().MQTTBrokerServers, ","),
		verbose:             true,
	}
}

// settleLogging 落地 keep-open 类会话的日志形态：带时间戳与前缀
// （原解析期的 verboseWithTime 推导）。须在 keep-open 推导完成后调用。
func settleLogging(config *AppNetcatConfig) {
	if !config.verbose {
		return
	}
	if config.verboseWithTime || config.keepOpen || isAppModeRequiredKeepOpen(config) {
		config.Logger = termout.NewLog(config.LogWriter, "["+constructorArgv0+"] ", log.LstdFlags|log.Lmsgprefix)
		config.verboseWithTime = true
	}
}

// splitLocalBind 拆出本地绑定的 IP 部分（原 determineNetworkAndAddress 的
// localbind 决策）。
func splitLocalBind(config *AppNetcatConfig) error {
	if config.localbind == "" {
		return nil
	}
	localbindIP, _, err := net.SplitHostPort(config.localbind)
	if err != nil {
		return fmt.Errorf("invalid local bind address: %v", err)
	}
	config.localbindIP = localbindIP
	return nil
}

// finalizeSession 构造收尾：默认 SNI、协商配置快照与会话设置装载。
// 调用前提：listenMode/host/port 等网络派生字段已就绪。
func finalizeSession(config *AppNetcatConfig) error {
	if config.tlsSNI == "" {
		if config.listenMode {
			config.tlsSNI = "localhost"
		} else {
			config.tlsSNI = config.host
		}
	}
	if sw, ok := config.LogWriter.(*termout.SwitchableWriter); ok {
		sw.Enable(config.verbose)
	}
	var err error
	config.connConfig, err = preinitNegotiationConfig(config)
	if err != nil {
		return err
	}
	config.ctx = easyp2p.WithSessionSettings(config.ctx, config.p2pSettings())
	return nil
}

// ─── nat-check ───

// NatCheckOptions 承载 nat-check 的结构化输入。
type NatCheckOptions struct {
	// STUNServers 原始清单：逗号分隔、'@文件' 或 URL（每行一个）；
	// 留空沿用库默认清单。
	STUNServers string
	// UDP 仅探测 UDP 出口（默认探测全部）。
	UDP bool
	// IPv4 / IPv6 收窄探测的协议族；两者同置为冲突。
	IPv4, IPv6 bool
	// LocalBind 指定出口网卡/本地绑定 ip:port。
	LocalBind string
}

// NewNatCheckConfig 构造 NAT 检测会话：不建立连接，用 STUN 探测各出口的
// 公网映射与 NAT 类型。
func NewNatCheckConfig(logWriter io.Writer, o NatCheckOptions) (*AppNetcatConfig, error) {
	config := newSessionConfig(logWriter)
	config.natchecker = true
	config.udpProtocol = o.UDP
	config.useIPv4, config.useIPv6 = o.IPv4, o.IPv6
	config.localbind = o.LocalBind
	if o.STUNServers != "" {
		config.stunSrv = o.STUNServers
	}

	if err := firstInit(config); err != nil {
		return nil, err
	}
	// 探测是功能模块而非连接会话；STUN 清单经 ctx 设置随探测下发。
	config.featureModulesRun = append(config.featureModulesRun, "nat-checker")
	if conflictCheck(config) != 0 {
		return nil, fmt.Errorf("conflicting options")
	}
	if err := splitLocalBind(config); err != nil {
		return nil, err
	}
	config.network = probeNetwork(o.UDP, o.IPv4, o.IPv6)
	if err := finalizeSession(config); err != nil {
		return nil, err
	}
	return config, nil
}

// probeNetwork 推导探测模块的网络标识（原 determineNetworkAndAddress 的
// 网络决策；探测运行期自行按 udpProtocol/useIPv4/useIPv6 重导出候选集）。
func probeNetwork(udp, ipv4, ipv6 bool) string {
	network := "tcp"
	if udp {
		network = "udp"
	}
	if ipv4 {
		network += "4"
	} else if ipv6 {
		network += "6"
	}
	return network
}

// stunSet 把逗号分隔的服务器清单规整为可比较的集合（列表经随机洗牌，
// 顺序不构成行为）。
func stunSet(servers []string) map[string]bool {
	set := make(map[string]bool, len(servers))
	for _, s := range servers {
		if s = strings.TrimSpace(s); s != "" {
			set[s] = true
		}
	}
	return set
}
