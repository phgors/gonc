package apps

// 12 号票守护测试：去全局化——同一进程内并行构造两个不同参数的会话，
// 各自的 STUN/信令设置与安全协商旋钮互不渗透；
// 跨包可变全局量清零后，会话状态只能来自每会话配置。

import (
	"io"
	"sync"
	"testing"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
	"github.com/threatexpert/gonc/v3/internal/secure"
)

const (
	isolationKeyA = "A9f#K2m!Q7x@L4v$R8p%T6z"
	isolationKeyB = "B8e#J1l!P6w@K5u$Q7o%T5y"
)

// TestParallelSessionSettingsIsolation 并行构造两个不同参数的会话：
// STUN 与信令 broker 列表各自跟随会话上下文，不串扰、不落在包级全局量上。
func TestParallelSessionSettingsIsolation(t *testing.T) {
	opts := [2]P2POptions{
		{SessionKey: isolationKeyA, STUNServers: strPtr("stun.a.example"), MQTTBrokers: strPtr("mqtt.a.example")},
		{SessionKey: isolationKeyB, STUNServers: strPtr("stun.b.example"), MQTTBrokers: strPtr("mqtt.b.example")},
	}
	configs := make([]*AppNetcatConfig, 2)
	errs := make([]error, 2)

	var wg sync.WaitGroup
	for i := range opts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			configs[i], errs[i] = NewP2PConfig(io.Discard, opts[i])
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("session %d parse: %v", i, err)
		}
	}

	settingsA := easyp2p.SessionSettingsFromContext(configs[0].ctx)
	settingsB := easyp2p.SessionSettingsFromContext(configs[1].ctx)

	if len(settingsA.STUNServers) != 1 || settingsA.STUNServers[0] != "stun.a.example" {
		t.Fatalf("session A STUN list = %v, want [stun.a.example]", settingsA.STUNServers)
	}
	if len(settingsB.STUNServers) != 1 || settingsB.STUNServers[0] != "stun.b.example" {
		t.Fatalf("session B STUN list = %v, want [stun.b.example]", settingsB.STUNServers)
	}
	if len(settingsA.MQTTBrokerServers) != 1 || settingsA.MQTTBrokerServers[0] != "mqtt.a.example" {
		t.Fatalf("session A broker list = %v, want [mqtt.a.example]", settingsA.MQTTBrokerServers)
	}
	if len(settingsB.MQTTBrokerServers) != 1 || settingsB.MQTTBrokerServers[0] != "mqtt.b.example" {
		t.Fatalf("session B broker list = %v, want [mqtt.b.example]", settingsB.MQTTBrokerServers)
	}
	// 会话设置继承库默认旋钮：部分构造不得把默认值零化。
	defaults := easyp2p.DefaultSessionSettings()
	if settingsA.TopicExchange != defaults.TopicExchange ||
		settingsA.PunchingShortTTL != defaults.PunchingShortTTL ||
		settingsA.PunchingRandomPortCount != defaults.PunchingRandomPortCount {
		t.Fatalf("session settings lost library defaults: %+v", settingsA)
	}
}

// TestP2PConfigCarriesExplicitSettingsThroughContext 显式给出的服务器清单
// 经构造器随会话上下文下发——设置不因构造路径不同而丢失。
func TestP2PConfigCarriesExplicitSettingsThroughContext(t *testing.T) {
	config, err := NewP2PConfig(io.Discard, P2POptions{
		SessionKey:  isolationKeyA,
		STUNServers: strPtr("stun.c.example"),
	})
	if err != nil {
		t.Fatalf("NewP2PConfig: %v", err)
	}
	settings := easyp2p.SessionSettingsFromContext(config.ctx)
	if len(settings.STUNServers) != 1 || settings.STUNServers[0] != "stun.c.example" {
		t.Fatalf("settings STUN list = %v, want [stun.c.example]", settings.STUNServers)
	}
}

// TestNegotiationKnobsSnapshotDefaults 安全协商旋钮降为默认值常量、
// 构造时快照进配置：改动一份配置的旋钮不影响后续构造的配置。
func TestNegotiationKnobsSnapshotDefaults(t *testing.T) {
	cfg := secure.NewNegotiationConfig()
	if cfg.UdpOutputBlockSize != secure.DefaultUdpOutputBlockSize ||
		cfg.KcpWindowSize != secure.DefaultKcpWindowSize ||
		cfg.KcpUpdateInterval != secure.DefaultKcpUpdateInterval ||
		cfg.KCPIdleTimeoutSecond != secure.DefaultKCPIdleTimeoutSecond ||
		cfg.UDPIdleTimeoutSecond != secure.DefaultUDPIdleTimeoutSecond ||
		cfg.UdpKeepAlivePayload != secure.DefaultUdpKeepAlivePayload {
		t.Fatalf("negotiation knobs not snapshotted from defaults: %+v", cfg)
	}

	cfg.KcpWindowSize = 99
	cfg.UDPIdleTimeoutSecond = 1
	fresh := secure.NewNegotiationConfig()
	if fresh.KcpWindowSize != secure.DefaultKcpWindowSize || fresh.UDPIdleTimeoutSecond != secure.DefaultUDPIdleTimeoutSecond {
		t.Fatal("mutating one session's knobs leaked into newly constructed configs")
	}
}
