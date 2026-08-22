package apps

// 迁移期一次性反射桥接验证：同参数下，结构化构造器与旧参数管线
// （AppNetcatConfigByArgs）产出的配置逐字段比对。绿后即删，不留库内。

import (
	"io"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

var defaultStunSpec = strings.Join(easyp2p.DefaultSessionSettings().STUNServers, ",")

// bridgeSkipFields 是逐字段比对跳过的字段：运行期/IO 字段（日志、上下文、
// 监听器）在两次独立构造中必然不同；随机派生结构（证书、洗牌后的清单）
// 由子字段与集合断言单独覆盖；Args 是解析器残留，行为面不读。
var bridgeSkipFields = map[string]bool{
	"ConsoleMode":                  true,
	"Logger":                       true,
	"LogWriter":                    true,
	"ctx":                          true,
	"Args":                         true,
	"goroutineConnectionCounter":   true,
	"callback_OnConnectionDestroy": true,
	"muxLocalListener":             true,
	"sessionReady":                 true,
	"connConfig":                   true, // 随机证书；子字段单独断言
	"runAppConfig":                 true, // 内嵌日志指针；子字段单独断言
	"arg_proxyc_Config":            true, // 内嵌日志指针；子字段单独断言
	"stunSrv":                      true, // 洗牌；集合比较
	"mqttServers":                  true, // 洗牌；集合比较
	"stunServers":                  true, // 洗牌；集合比较
	"mqttBrokerServers":            true, // 洗牌；集合比较
}

// bridgeField 经反射读取（含解引用）配置字段值。
func bridgeField(t *testing.T, c *AppNetcatConfig, name, sub string) any {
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
			// runAppConfig 按所选应用持有不同结构；探针字段不适配时两侧对称返回 nil。
			return nil
		}
		if !sv.CanInterface() {
			sv = reflect.NewAt(sv.Type(), unsafe.Pointer(sv.UnsafeAddr())).Elem()
		}
		return sv.Interface()
	}
	return v.Interface()
}

// assertBridgeEquivalent 双跑比对：全部行为字段逐一深比较，随机清单按集合比较，
// 派生结构（协商配置、应用配置、代理配置）按行为子字段断言。
func assertBridgeEquivalent(t *testing.T, newC, oldC *AppNetcatConfig) {
	t.Helper()
	typ := reflect.TypeOf(*newC)
	newV := reflect.ValueOf(newC).Elem()
	oldV := reflect.ValueOf(oldC).Elem()
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if bridgeSkipFields[name] {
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

	for _, list := range []struct {
		field string
		slice bool
	}{
		{"stunSrv", false},
		{"mqttServers", false},
		{"stunServers", true},
		{"mqttBrokerServers", true},
	} {
		nv := newV.FieldByName(list.field)
		ov := oldV.FieldByName(list.field)
		if !nv.CanInterface() {
			nv = reflect.NewAt(nv.Type(), unsafe.Pointer(nv.UnsafeAddr())).Elem()
			ov = reflect.NewAt(ov.Type(), unsafe.Pointer(ov.UnsafeAddr())).Elem()
		}
		if !reflect.DeepEqual(stunSet(toStrings(nv.Interface(), list.slice)), stunSet(toStrings(ov.Interface(), list.slice))) {
			t.Errorf("%s set differs: new=%v old=%v", list.field, nv.Interface(), ov.Interface())
		}
	}

	for _, probe := range []struct{ field, sub string }{
		{"connConfig", "SecureLayer"},
		{"connConfig", "KeyType"},
		{"connConfig", "Key"},
		{"connConfig", "IsClient"},
		{"connConfig", "KcpWithUDP"},
		{"connConfig", "KcpEncryption"},
		{"connConfig", "InsecureSkipVerify"},
		{"connConfig", "TlsSNI"},
		{"connConfig", "Certs"}, // 无 TLS 场景两侧均为空
		{"arg_proxyc_Config", "Prot"},
		{"arg_proxyc_Config", "Network"},
		{"arg_proxyc_Config", "ServerHost"},
		{"arg_proxyc_Config", "ServerPort"},
		{"arg_proxyc_Config", "User"},
		{"arg_proxyc_Config", "Pass"},
		{"arg_proxyc_Config", "PresharedKey"},
		{"arg_proxyc_Config", "TlsEnabled"},
		{"arg_proxyc_Config", "KcpWithUDP"},
		{"runAppConfig", "Username"},
		{"runAppConfig", "Password"},
		{"runAppConfig", "EnableConnect"},
		{"runAppConfig", "EnableUDP"},
		{"runAppConfig", "EnableBind"},
		{"runAppConfig", "EnableHTTP"},
		{"runAppConfig", "EnableSocks5"},
		{"runAppConfig", "ServerIP"},
		{"runAppConfig", "Localbind"},
		{"runAppConfig", "UpstreamProxy"},
		{"runAppConfig", "Engine"},
		{"runAppConfig", "AppMode"},
		{"runAppConfig", "LinkLocalConf"},
		{"runAppConfig", "LinkRemoteConf"},
	} {
		nv := bridgeField(t, newC, probe.field, probe.sub)
		ov := bridgeField(t, oldC, probe.field, probe.sub)
		if !reflect.DeepEqual(nv, ov) {
			t.Errorf("derived %s.%s: new=%v old=%v", probe.field, probe.sub, nv, ov)
		}
	}
}

func toStrings(v any, slice bool) []string {
	switch x := v.(type) {
	case string:
		return strings.Split(x, ",")
	case []string:
		return x
	case nil:
		return nil
	default:
		if slice {
			rv := reflect.ValueOf(v)
			out := make([]string, rv.Len())
			for i := range out {
				out[i] = rv.Index(i).String()
			}
			return out
		}
		return nil
	}
}

// TestNatCheckBridgeConstructorMatchesLegacy nat-check：构造器与旧管线同参数
// 产出的配置逐字段等价。
func TestNatCheckBridgeConstructorMatchesLegacy(t *testing.T) {
	cases := []struct {
		name  string
		opts  NatCheckOptions
		legacy []string
	}{
		{"bare", NatCheckOptions{}, []string{"-nat-checker"}},
		{"stun list", NatCheckOptions{STUNServers: "a.example,b.example"},
			[]string{"-nat-checker", "-stunsrv", "a.example,b.example"}},
		{"udp ipv4", NatCheckOptions{UDP: true, IPv4: true},
			[]string{"-nat-checker", "-u", "-4"}},
		{"ipv6", NatCheckOptions{IPv6: true},
			[]string{"-nat-checker", "-6"}},
		{"interface", NatCheckOptions{LocalBind: "192.168.1.5:0"},
			[]string{"-nat-checker", "-local", "192.168.1.5:0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newC, err := NewNatCheckConfig(io.Discard, tc.opts)
			if err != nil {
				t.Fatalf("NewNatCheckConfig: %v", err)
			}
			oldC, err := AppNetcatConfigByArgs(io.Discard, "gonc", tc.legacy)
			if err != nil {
				t.Fatalf("legacy parse %v: %v", tc.legacy, err)
			}
			assertBridgeEquivalent(t, newC, oldC)
		})
	}
}
