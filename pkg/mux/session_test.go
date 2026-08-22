package mux

// 会话原语的引擎无关回环测试：同一对 net.Pipe 两侧各执一个 Session，
// 校验 Open/Accept 对偶、默认引擎选择、未知引擎报错与 yamux 并发流
// 容量（≥256）。不依赖真实网络。

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// newSessionPair 在内存管道两端按互补角色建立一对会话。
func newSessionPair(t *testing.T, cfg Config) (*Session, *Session) {
	t.Helper()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		c1.Close()
		c2.Close()
	})
	cfg.IsClient = true
	client, err := NewSession(c1, cfg)
	if err != nil {
		t.Fatalf("NewSession(client): %v", err)
	}
	cfg.IsClient = false
	server, err := NewSession(c2, cfg)
	if err != nil {
		t.Fatalf("NewSession(server): %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

func TestSessionDefaultEngineIsSmux(t *testing.T) {
	client, server := newSessionPair(t, Config{})
	if client.smuxSession == nil || server.smuxSession == nil {
		t.Fatal("零值 Config 未落到 smux 默认引擎")
	}

	stream, err := client.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	accepted, err := server.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	go func() {
		_, _ = stream.Write([]byte("hello-smux"))
		stream.Close()
	}()
	buf := make([]byte, 32)
	n, err := accepted.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "hello-smux" {
		t.Fatalf("payload = %q, want %q", string(buf[:n]), "hello-smux")
	}
}

func TestSessionUnknownEngineRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := NewSession(c1, Config{Engine: "quux"}); err == nil {
		t.Fatal("未知引擎未被拒绝")
	}
}

func TestSessionCloseTerminatesAccept(t *testing.T) {
	client, server := newSessionPair(t, Config{})
	client.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := server.Accept()
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("会话关闭后 Accept 仍成功返回")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("会话关闭后 Accept 未及时返回")
	}
	// IsClosed 只反映本端关闭（引擎语义），本端 Close 后必须置位
	server.Close()
	if !server.IsClosed() {
		t.Fatal("本端 Close 后 IsClosed 未置位")
	}
}

// TestSessionYamuxConcurrentStreams 校验 yamux 引擎路径：≥256 条并发流
// 各自独立完成 echo 回程（工单 02 验收项）。
func TestSessionYamuxConcurrentStreams(t *testing.T) {
	const streams = 256
	client, server := newSessionPair(t, Config{Engine: EngineYamux, KeepAliveTimeout: 10})

	go func() {
		for {
			stream, err := server.Accept()
			if err != nil {
				return
			}
			go func(s net.Conn) {
				_, _ = io.Copy(s, s)
				s.Close()
			}(stream)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(streams)
	for i := 0; i < streams; i++ {
		go func(idx int) {
			defer wg.Done()
			stream, err := client.Open()
			if err != nil {
				t.Errorf("stream %d Open: %v", idx, err)
				return
			}
			defer stream.Close()
			payload := fmt.Sprintf("yamux-stream-%d", idx)
			if _, err := stream.Write([]byte(payload)); err != nil {
				t.Errorf("stream %d Write: %v", idx, err)
				return
			}
			buf := make([]byte, len(payload))
			stream.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(stream, buf); err != nil {
				t.Errorf("stream %d ReadFull: %v", idx, err)
				return
			}
			if string(buf) != payload {
				t.Errorf("stream %d payload = %q, want %q", idx, string(buf), payload)
			}
		}(i)
	}
	wg.Wait()
}

// TestSessionKeepAliveDisabledConfig 校验 KeepAliveTimeout=0 时两引擎的
// keep-alive 均关闭（长空闲会话不被引擎自杀）。
func TestSessionKeepAliveDisabledConfig(t *testing.T) {
	yamuxCfg := yamuxConfigFor(Config{Engine: EngineYamux})
	if yamuxCfg.EnableKeepAlive {
		t.Fatal("KeepAliveTimeout=0 时 yamux keep-alive 未关闭")
	}

	smuxSessionCfg := smuxConfigFor(Config{})
	if !smuxSessionCfg.KeepAliveDisabled {
		t.Fatal("KeepAliveTimeout=0 时 smux keep-alive 未关闭")
	}
}
