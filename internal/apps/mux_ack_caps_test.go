package apps

// ACK caps 编解码与 pp=v2 能力失配的裸测（arch-deepening-3 票 08）：
// parseAckCaps 此前零测试引用（老版本无 caps 段 → 空集合的兼容语义）、
// 失配分支（L 配 pp=v2 而对端 ACK 无 pp_v2 能力位）零覆盖。

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseAckCaps(t *testing.T) {
	tests := []struct {
		name string
		ack  string
		want map[string]bool
	}{
		{"完整 caps 段", "OK:127.0.0.1:1080;caps=pp_v2,mep", map[string]bool{"pp_v2": true, "mep": true}},
		{"老版本无 caps 段", "OK:127.0.0.1:1080", map[string]bool{}},
		{"none 形态", "OK:none;caps=pp_v2", map[string]bool{"pp_v2": true}},
		{"caps 空值", "OK:x;caps=", map[string]bool{}},
		{"多段中仅 caps 生效", "OK:addr;other=1;caps=pp_v2", map[string]bool{"pp_v2": true}},
		{"逗号间空项忽略", "OK:x;caps=pp_v2,,mep", map[string]bool{"pp_v2": true, "mep": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseAckCaps(tt.ack)
			if len(got) != len(tt.want) {
				t.Fatalf("parseAckCaps(%q) = %v, want %v", tt.ack, got, tt.want)
			}
			for k := range tt.want {
				if !got[k] {
					t.Fatalf("parseAckCaps(%q) 缺能力位 %q", tt.ack, k)
				}
			}
		})
	}
}

// TestLinkHandshakePPv2CapabilityMismatch L 端配 pp=v2、对端（scripted
// 假 agent）ACK 无 caps 能力位——握手必须以「升级对端」语义失败。
func TestLinkHandshakePPv2CapabilityMismatch(t *testing.T) {
	entryConn, agentConn := net.Pipe()
	defer entryConn.Close()
	defer agentConn.Close()

	// 假 agent：发 linkagent hello → 读走 R 配置 → 回老版本形态 ACK（无 caps）
	go func() {
		hello := make([]byte, 16)
		if _, err := agentConn.Read(hello); err != nil {
			return
		}
		conf := make([]byte, 256)
		agentConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, err := agentConn.Read(conf)
			if err != nil || n == 0 {
				return
			}
			if conf[n-1] == '\n' {
				break
			}
		}
		agentConn.Write([]byte("OK:1.2.3.4:1080\n"))
		// 保持连接直到对端关闭
		agentConn.SetReadDeadline(time.Time{})
		agentConn.Read(make([]byte, 1))
	}()

	cfg := &MuxSessionConfig{
		AppMuxConfig: AppMuxConfig{Logger: newDiscardLogger()},
		SessionConn:  entryConn,
	}
	err := runLinkSessionWithHandshake(cfg, "s5://127.0.0.1:0?pp=v2", "none")
	if err == nil {
		t.Fatal("对端无 pp_v2 能力位时握手应失败")
	}
	if want := "pp_v2"; !strings.Contains(err.Error(), want) {
		t.Fatalf("错误应含 %q 能力位语义, got %v", want, err)
	}
}
