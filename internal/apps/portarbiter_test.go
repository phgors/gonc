package apps

import (
	"net"
	"testing"
	"time"
)

// bindLoopback 仲裁器测试用的 bind 函数：真实回环监听。
func bindLoopback() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

// TestPortArbiterAcquire 表驱动钉死抢占规则：Legacy 持有不可踢、指纹
// 匹配才允许抢占（旧监听被关闭驱逐）、释放后端口回到空闲。
func TestPortArbiterAcquire(t *testing.T) {
	const key = "127.0.0.1:19999"

	t.Run("空闲端口直接占用并释放", func(t *testing.T) {
		arb := &portArbiter{}
		ln, release, err := arb.Acquire(key, "fp1", bindLoopback, nil)
		if err != nil {
			t.Fatalf("acquire: %v", err)
		}
		release()
		ln.Close()
		// 释放后条目应已注销：Legacy 再占不受阻
		ln2, release2, err := arb.Acquire(key, "", bindLoopback, nil)
		if err != nil {
			t.Fatalf("acquire after release: %v", err)
		}
		release2()
		ln2.Close()
	})

	t.Run("Legacy 持有者不可被踢", func(t *testing.T) {
		arb := &portArbiter{}
		ln, release, err := arb.Acquire(key, "", bindLoopback, nil)
		if err != nil {
			t.Fatalf("legacy acquire: %v", err)
		}
		defer release()
		defer ln.Close()

		_, _, err = arb.Acquire(key, "fp1", bindLoopback, nil)
		if err == nil {
			t.Fatal("expected preemption denied for legacy holder")
		}
	})

	t.Run("指纹不匹配拒绝抢占", func(t *testing.T) {
		arb := &portArbiter{}
		ln, release, err := arb.Acquire(key, "fp1", bindLoopback, nil)
		if err != nil {
			t.Fatalf("first acquire: %v", err)
		}
		defer release()
		defer ln.Close()

		_, _, err = arb.Acquire(key, "fp2", bindLoopback, nil)
		if err == nil {
			t.Fatal("expected preemption denied for mismatched fingerprint")
		}
		// 无指纹的新请求同样拒绝
		_, _, err = arb.Acquire(key, "", bindLoopback, nil)
		if err == nil {
			t.Fatal("expected preemption denied for fingerprint-less request")
		}
	})

	t.Run("指纹匹配允许抢占并踢旧", func(t *testing.T) {
		arb := &portArbiter{}
		ln1, release1, err := arb.Acquire(key, "fp1", bindLoopback, nil)
		if err != nil {
			t.Fatalf("first acquire: %v", err)
		}

		ln2, release2, err := arb.Acquire(key, "fp1", bindLoopback, nil)
		if err != nil {
			release1()
			ln1.Close()
			t.Fatalf("preempt with matching fingerprint: %v", err)
		}
		defer release2()
		defer ln2.Close()

		// 旧监听被仲裁器关闭：Accept 立即报错
		acceptErr := make(chan error, 1)
		go func() { _, err := ln1.Accept(); acceptErr <- err }()
		select {
		case err := <-acceptErr:
			if err == nil {
				t.Fatal("old listener still accepting after preemption")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("old listener did not surface closure")
		}
		release1() // 旧持有者的释放不得误删新持有者
		if _, ok := arb.entries.Load(key); !ok {
			t.Fatal("stale release evicted the new owner")
		}
	})

	t.Run("bind 失败不登记条目", func(t *testing.T) {
		arb := &portArbiter{}
		_, _, err := arb.Acquire(key, "fp1", func() (net.Listener, error) {
			return nil, net.ErrClosed
		}, nil)
		if err == nil {
			t.Fatal("expected bind error to propagate")
		}
		if _, ok := arb.entries.Load(key); ok {
			t.Fatal("failed bind must not register an entry")
		}
	})
}
