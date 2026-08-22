package cli_test

import (
	"io"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/cli"
)

// p2pNonBehaviorFields 是双跑对比跳过的字段：
// 运行期/IO 字段（日志、上下文、监听器）在两次独立解析中必然不同；
// 复杂派生结构（协商配置含随机生成的证书、内置应用配置含日志指针）
// 无法整体 DeepEqual，其行为子字段由 assertDerivedBehavior 单独断言；
// stunSrv/mqttServers 经全局随机洗牌，按集合比较。
var p2pNonBehaviorFields = map[string]bool{
	"ConsoleMode":                  true, // RunParsed 统一置位
	"Logger":                       true,
	"LogWriter":                    true,
	"ctx":                          true,
	"goroutineConnectionCounter":   true,
	"callback_OnConnectionDestroy": true,
	"muxLocalListener":             true, // 运行期监听器
	"sessionReady":                 true, // 运行期状态
	"connConfig":                   true, // 随机证书；子字段单独断言
	"runAppConfig":                 true, // 内置应用配置（内嵌日志指针）；子字段单独断言
	"arg_proxyc_Config":            true, // 内嵌日志指针；子字段单独断言
	"accessControl":                true, // 内嵌日志指针；存在性由 -acl 旗标断言
	"stunSrv":                      true, // 随机洗牌；集合比较
	"mqttServers":                  true, // 随机洗牌；集合比较
	"stunServers":                  true, // 随机洗牌；集合比较
	"mqttBrokerServers":            true, // 随机洗牌；集合比较
}

// stringSet 把逗号分隔的列表规整为可比较的集合。
func stringSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out[item] = true
		}
	}
	return out
}

// derivedField 经反射读取 AppNetcatConfig 的私有字段（含接口与
// 指针的逐层解引用；runAppConfig 以 any 存放各应用的专属配置）。
func derivedField(t *testing.T, c *apps.AppNetcatConfig, name, sub string) any {
	t.Helper()
	v := reflect.ValueOf(c).Elem().FieldByName(name)
	if !v.IsValid() {
		t.Fatalf("field %s missing", name)
	}
	if !v.CanInterface() {
		v = reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
	}
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		sv := v.Elem().FieldByName(sub)
		if !sv.IsValid() {
			// runAppConfig 按所选应用持有不同结构；探针字段不适配时两侧
			// 对称返回 nil，不匹配的情形仍由 DeepEqual 暴露。
			return nil
		}
		if !sv.CanInterface() {
			sv = reflect.NewAt(sv.Type(), unsafe.Pointer(sv.UnsafeAddr())).Elem()
		}
		return sv.Interface()
	}
	return v.Interface()
}

// assertDerivedBehavior 对无法整体比较的派生结构断言行为子字段：
// 安全协商层与凭据类型、中继目标、链路隧道引擎形态。
func assertDerivedBehavior(t *testing.T, newC, oldC *apps.AppNetcatConfig) {
	t.Helper()
	for _, probe := range []struct{ field, sub string }{
		{"connConfig", "SecureLayer"},
		{"connConfig", "KeyType"},
		{"connConfig", "IsClient"},
		{"connConfig", "KcpWithUDP"},
		{"arg_proxyc_Config", "Prot"},
		{"arg_proxyc_Config", "Network"},
		{"arg_proxyc_Config", "ServerHost"},
		{"arg_proxyc_Config", "ServerPort"},
		{"runAppConfig", "Engine"},
		{"runAppConfig", "AppMode"},
		{"runAppConfig", "LinkLocalConf"},
		{"runAppConfig", "LinkRemoteConf"},
	} {
		nv := derivedField(t, newC, probe.field, probe.sub)
		ov := derivedField(t, oldC, probe.field, probe.sub)
		if !reflect.DeepEqual(nv, ov) {
			t.Errorf("derived %s.%s: new=%v old=%v", probe.field, probe.sub, nv, ov)
		}
	}
}

// assertConfigsEquivalent 逐一深比较两份配置的全部字段（跳过清单见上），
// 私有字段经反射读取。同一解析管线对相同输入产出等值结构。
func assertConfigsEquivalent(t *testing.T, newC, oldC *apps.AppNetcatConfig) {
	t.Helper()
	typ := reflect.TypeOf(*newC)
	newV := reflect.ValueOf(newC).Elem()
	oldV := reflect.ValueOf(oldC).Elem()
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if p2pNonBehaviorFields[name] {
			continue
		}
		nf := newV.Field(i)
		of := oldV.Field(i)
		if !nf.CanInterface() {
			nf = reflect.NewAt(nf.Type(), unsafe.Pointer(nf.UnsafeAddr())).Elem()
			of = reflect.NewAt(of.Type(), unsafe.Pointer(of.UnsafeAddr())).Elem()
		}
		if !reflect.DeepEqual(nf.Interface(), of.Interface()) {
			t.Errorf("behavior field %s: new=%v old=%v", name, nf.Interface(), of.Interface())
		}
	}

	for _, list := range []string{"stunSrv", "mqttServers"} {
		nv := newV.FieldByName(list).String()
		ov := oldV.FieldByName(list).String()
		if !reflect.DeepEqual(stringSet(nv), stringSet(ov)) {
			t.Errorf("%s set differs: new=%q old=%q", list, nv, ov)
		}
	}
	for _, list := range []string{"stunServers", "mqttBrokerServers"} {
		nv := newV.FieldByName(list)
		ov := oldV.FieldByName(list)
		if !nv.CanInterface() {
			nv = reflect.NewAt(nv.Type(), unsafe.Pointer(nv.UnsafeAddr())).Elem()
			ov = reflect.NewAt(ov.Type(), unsafe.Pointer(ov.UnsafeAddr())).Elem()
		}
		ns := map[string]bool{}
		for _, item := range nv.Interface().([]string) {
			ns[item] = true
		}
		os := map[string]bool{}
		for _, item := range ov.Interface().([]string) {
			os[item] = true
		}
		if !reflect.DeepEqual(ns, os) {
			t.Errorf("%s set differs: new=%v old=%v", list, ns, os)
		}
	}
	assertDerivedBehavior(t, newC, oldC)
}

// TestP2PSubcommandEquivalentToLegacy 双跑验证等价性：
// `gonc p2p` 新入口翻译后经同一解析管线产出的配置，与旧等价旗标
// 直接解析的配置在全部 P2P 行为字段上一致。
func TestP2PSubcommandEquivalentToLegacy(t *testing.T) {
	cases := []struct {
		name string
		new_ []string // `gonc p2p` 之后的参数
		old  []string // 配置管线的等价参数
	}{
		{"plain session", []string{"Str0ngK3yA"}, []string{"-p2p", "Str0ngK3yA"}},
		{"lan discovery", []string{"Str0ngK3yA", "--lan"}, []string{"-p2p", "Str0ngK3yA", "-lan"}},
		{"lan passive", []string{"Str0ngK3yA", "--lan-passive"}, []string{"-p2p", "Str0ngK3yA", "-lan-passive"}},
		{"p2p with lan", []string{"Str0ngK3yA", "--p2p-with-lan"}, []string{"-p2p", "Str0ngK3yA", "-p2p-with-lan"}},
		{"mqtt wait rendezvous", []string{"Str0ngK3yA", "--wait"}, []string{"-p2p", "Str0ngK3yA", "-mqtt-wait"}},
		{"mqtt hello rendezvous", []string{"Str0ngK3yA", "--hello"}, []string{"-p2p", "Str0ngK3yA", "-mqtt-hello"}},
		{"shadow stream", []string{"Str0ngK3yA", "--ss"}, []string{"-p2p", "Str0ngK3yA", "-ss"}},
		{"plain transport", []string{"Str0ngK3yA", "--plain"}, []string{"-p2p", "Str0ngK3yA", "-plain"}},
		{"explicit tls", []string{"Str0ngK3yA", "--tls"}, []string{"-p2p", "Str0ngK3yA", "-tls"}},
		{"kcp", []string{"Str0ngK3yA", "--kcp"}, []string{"-p2p", "Str0ngK3yA", "-kcp"}},
		{"udp", []string{"Str0ngK3yA", "--udp"}, []string{"-p2p", "Str0ngK3yA", "-u"}},
		{"relay fallback", []string{"Str0ngK3yA", "--relay-fallback", "socks5://1.2.3.4:1080"},
			[]string{"-p2p", "Str0ngK3yA", "-x2", "socks5://1.2.3.4:1080"}},
		{"relay", []string{"Str0ngK3yA", "--relay", "socks5://1.2.3.4:1080"},
			[]string{"-p2p", "Str0ngK3yA", "-x", "socks5://1.2.3.4:1080"}},
		{"stun list", []string{"Str0ngK3yA", "--stun", "stun.a,stun.b"}, []string{"-p2p", "Str0ngK3yA", "-stunsrv", "stun.a,stun.b"}},
		{"broker list", []string{"Str0ngK3yA", "--broker", "m1.example,m2.example"},
			[]string{"-p2p", "Str0ngK3yA", "-mqttsrv", "m1.example,m2.example"}},
		{"link tunnel", []string{"Str0ngK3yA", "--link", "1080"}, []string{"-p2p", "Str0ngK3yA", "-link", "1080"}},
		{"linkagent", []string{"Str0ngK3yA", "--linkagent"}, []string{"-p2p", "Str0ngK3yA", "-linkagent"}},
		{"report url", []string{"Str0ngK3yA", "--report-url", "https://x/api"}, []string{"-p2p", "Str0ngK3yA", "-p2p-report-url", "https://x/api"}},
		{"acl", []string{"Str0ngK3yA", "--acl", "../../acl-example.txt"}, []string{"-p2p", "Str0ngK3yA", "-acl", "../../acl-example.txt"}},
		{"local bind", []string{"Str0ngK3yA", "--local", "0.0.0.0:0"}, []string{"-p2p", "Str0ngK3yA", "-local", "0.0.0.0:0"}},
		{"quiet", []string{"Str0ngK3yA", "--quiet"}, []string{"-p2p", "Str0ngK3yA", "-v=false"}},
		{"progress", []string{"Str0ngK3yA", "--progress"}, []string{"-p2p", "Str0ngK3yA", "-P"}},
		{"ipv4", []string{"Str0ngK3yA", "--ipv4"}, []string{"-p2p", "Str0ngK3yA", "-4"}},
		{"combo lan kcp wait", []string{"Str0ngK3yA", "--lan", "--kcp", "--wait"},
			[]string{"-p2p", "Str0ngK3yA", "-lan", "-kcp", "-mqtt-wait"}},
		{"combo linkagent fallback wait", []string{"Str0ngK3yA", "--linkagent", "--relay-fallback", "socks5://1.2.3.4:1080", "--wait"},
			[]string{"-p2p", "Str0ngK3yA", "-linkagent", "-x2", "socks5://1.2.3.4:1080", "-mqtt-wait"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			translated, err := cli.P2PLegacyArgs(tc.new_)
			if err != nil {
				t.Fatalf("P2PLegacyArgs(%v): %v", tc.new_, err)
			}
			newConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
			if err != nil {
				t.Fatalf("new entry parse %v: %v", translated, err)
			}
			oldConfig, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", tc.old)
			if err != nil {
				t.Fatalf("legacy entry parse %v: %v", tc.old, err)
			}

			assertConfigsEquivalent(t, newConfig, oldConfig)
		})
	}
}

// TestP2PSubcommandDefaultCrypto 验证默认加密语义随行：
// 不带 --plain 时默认启用 TLS，会话密钥派生凭据。
func TestP2PSubcommandDefaultCrypto(t *testing.T) {
	translated, err := cli.P2PLegacyArgs([]string{"Str0ngK3yA"})
	if err != nil {
		t.Fatalf("P2PLegacyArgs: %v", err)
	}
	config, err := apps.AppNetcatConfigByArgs(io.Discard, "gonc", translated)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := reflect.ValueOf(config).Elem()
	tls := reflect.NewAt(v.FieldByName("tlsEnabled").Type(), unsafe.Pointer(v.FieldByName("tlsEnabled").UnsafeAddr())).Elem().Bool()
	if !tls {
		t.Error("P2P 默认应启用 TLS")
	}
	psk := reflect.NewAt(v.FieldByName("presharedKey").Type(), unsafe.Pointer(v.FieldByName("presharedKey").UnsafeAddr())).Elem().String()
	if psk != "Str0ngK3yA" {
		t.Errorf("会话密钥应派生凭据, got presharedKey=%s", psk)
	}
}
