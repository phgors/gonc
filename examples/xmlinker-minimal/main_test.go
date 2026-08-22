package main

// 接入示例的守护测试：全链路（打洞→kcp-under-tls→yamux→SOCKS5 原语）
// 单进程双端点回环跑通，防止示例随 pkg API 演进腐化。

import (
	"io"
	"testing"
)

func TestXmlinkerMinimalRoundtrip(t *testing.T) {
	if err := run(io.Discard); err != nil {
		t.Fatalf("minimal chain failed: %v", err)
	}
}
