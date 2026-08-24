package termout

import (
	"bytes"
	"strings"
	"testing"
)

// SwitchableWriter 的进度协议拥有面测试：字节形状判定、禁用丢弃、
// 短进度补空擦除、节流（密日志下的进度抑制）、Progressf 的 \r 归属，
// 以及组合根的两个配置助手。此前本包零测试。

func TestIsProgressWrite(t *testing.T) {
	tests := []struct {
		name string
		p    string
		want bool
	}{
		{"\\r 结尾且无 \\n", "IN: 1B\r", true},
		{"含 \\n 不算", "IN: 1B\r\n", false},
		{"非 \\r 结尾", "IN: 1B\n", false},
		{"空写入", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isProgressWrite([]byte(tt.p)); got != tt.want {
				t.Fatalf("isProgressWrite(%q) = %v, want %v", tt.p, got, tt.want)
			}
		})
	}
}

func TestSwitchableWriterDisabledDiscards(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, false)

	n, err := sw.Write([]byte("hidden\n"))
	if err != nil || n != len("hidden\n") {
		t.Fatalf("disabled Write: n=%d err=%v", n, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("禁用期不应落字节，got %q", buf.String())
	}

	sw.Enable(true)
	if _, err := sw.Write([]byte("shown\n")); err != nil {
		t.Fatalf("enabled Write: %v", err)
	}
	if buf.String() != "shown\n" {
		t.Fatalf("启用后应透传，got %q", buf.String())
	}
}

func TestProgressPaddingCoversStaleLine(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, true)

	sw.Progressf("abcdef") // 6 字符进度行
	if s := buf.String(); s != "abcdef\r" {
		t.Fatalf("首条进度行 got %q", s)
	}

	sw.Progressf("ab") // 短进度必须补空盖住上一条
	if s := buf.String(); s != "abcdef\rab    \r" {
		t.Fatalf("补空后 got %q", s)
	}

	// 幽灵擦除：进度（可见长 4）之后的短日志（可见长 2）在 \n 前补空擦除
	//（lastProgressLen 记的是未填充的可见长度，等长不触发）
	sw.Progressf("abcd")
	if _, err := sw.Write([]byte("hi\n")); err != nil {
		t.Fatalf("log write: %v", err)
	}
	if s := buf.String(); s != "abcdef\rab    \rabcd\rhi  \n" {
		t.Fatalf("擦除后 got %q", s)
	}
}

func TestProgressfThrottledUnderDenseLogs(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, true)

	sw.Progressf("first") // 首条进度：lastProgressWriteTime 零值，必然放行
	if !strings.Contains(buf.String(), "first\r") {
		t.Fatalf("首条进度被误抑制: %q", buf.String())
	}

	if _, err := sw.Write([]byte("dense log\n")); err != nil {
		t.Fatalf("log write: %v", err)
	}
	before := buf.Len()

	// 密日志（<1s）且进度未憋过 10s → 本条进度抑制
	sw.Progressf("suppressed")
	if buf.Len() != before {
		t.Fatalf("密日志下的进度应被抑制，got %q", buf.String())
	}
}

func TestProgressfOwningCarriageReturn(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, true)
	sw.Progressf("IN: %d bytes, %02d:%02d:%02d", 1024, 1, 2, 3)
	s := buf.String()
	if !strings.HasSuffix(s, "\r") || strings.Contains(s, "\n") {
		t.Fatalf("Progressf 必须产出 \\r 结尾且无 \\n 的进度行，got %q", s)
	}
	if !strings.HasPrefix(s, "IN: 1024 bytes, 01:02:03") {
		t.Fatalf("格式化结果不符: %q", s)
	}
}

func TestReuseOrNew(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, true)

	if got := ReuseOrNew(sw); got != sw {
		t.Fatal("SwitchableWriter 应原样复用（不重包）")
	}
	wrapped := ReuseOrNew(&buf)
	if wrapped == nil || wrapped == sw {
		t.Fatal("普通 writer 应包新层")
	}
	if _, err := wrapped.Write([]byte("x\n")); err != nil || buf.String() != "x\n" {
		t.Fatalf("新层应落到底层: %q err=%v", buf.String(), err)
	}
}

func TestSetEnabled(t *testing.T) {
	var buf bytes.Buffer
	sw := NewSwitchableWriter(&buf, true)

	SetEnabled(&buf, false) // 非 SwitchableWriter：静默忽略
	if !sw.enabled {
		t.Fatal("普通 writer 不应影响别的实例")
	}

	SetEnabled(sw, false)
	if sw.enabled {
		t.Fatal("SwitchableWriter 应被停用")
	}
}

func TestNewLogTimestampPrefix(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLog(&buf, "[tag] ")
	logger.Printf("hello")
	s := buf.String()
	if !strings.HasPrefix(s, "20") || !strings.Contains(s, " [tag] hello") {
		t.Fatalf("时间戳与前缀形态不符: %q", s)
	}
}
