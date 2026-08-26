package p2p_test

// 门面层并发接纳压测（ADR 0013/0014 场景抬到新门面）：8 台"设备"同窗
// 并发拨号（异套件混入——6 台 ss、2 台 plain，钉住每对端独立套件协商，
// 对应旧形态混入的兼容面），常驻监听端全部并行接纳、各自独立建连并完成
// 「写一行 → 回显」。不断言精确耗时（防 flaky），只断言全部建立且互不
// 阻塞；与库开发文档（docs/p2p-library.md）的常驻示例同构。

import (
	"bufio"
	"fmt"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/p2p"
)

// TestFacadeParallelAdmissionStress 门面并发压测：同一 Listener 同窗接纳
// 8 个并发拨号，每条连接独立完成一行回显。
func TestFacadeParallelAdmissionStress(t *testing.T) {
	baseCtx, cfg := newLoopbackFacadeCfg(t, "facade-stress-key")

	ln, err := p2p.Listen(baseCtx, cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// 常驻等待端：每条接入连接独立「读一行 → 回显一行」。
	echoed := make(chan string, 16)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c *p2p.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(60 * time.Second))
				line, rerr := bufio.NewReader(c).ReadString('\n')
				if rerr != nil {
					return
				}
				if _, werr := c.Write([]byte("echo:" + line)); werr == nil {
					echoed <- line
				}
			}(conn)
		}
	}()

	// 8 台设备同窗并发：前 6 台 ss 套件，后 2 台 plain（异套件混入，
	// 每对端经会合控制段独立协商）。
	const total = 8
	const plainPeers = 2
	dialErr := make(chan error, total)
	for i := 0; i < total; i++ {
		i := i
		go func() {
			peerCfg := cfg
			if i < total-plainPeers {
				peerCfg.CipherSuite = "ss"
			} else {
				peerCfg.CipherSuite = "plain"
			}
			conn, derr := p2p.Dial(baseCtx, peerCfg)
			if derr != nil {
				dialErr <- fmt.Errorf("peer %d dial: %w", i, derr)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			payload := fmt.Sprintf("stress-peer-%d\n", i)
			if _, werr := conn.Write([]byte(payload)); werr != nil {
				dialErr <- fmt.Errorf("peer %d write: %w", i, werr)
				return
			}
			resp, rerr := bufio.NewReader(conn).ReadString('\n')
			if rerr != nil {
				dialErr <- fmt.Errorf("peer %d read echo: %w", i, rerr)
				return
			}
			if resp != "echo:"+payload {
				dialErr <- fmt.Errorf("peer %d echo mismatch: %q", i, resp)
			}
		}()
	}

	// 全部 8 条消息都在时限内回显，且无任何拨号侧错误（不断言精确耗时）。
	got := make(map[string]bool)
	deadline := time.After(90 * time.Second)
	for len(got) < total {
		select {
		case msg := <-echoed:
			got[msg] = true
		case err := <-dialErr:
			t.Fatal(err)
		case <-deadline:
			t.Fatalf("仅 %d/%d 台设备完成接入互传（并行接纳被阻塞？）", len(got), total)
		}
	}
}
