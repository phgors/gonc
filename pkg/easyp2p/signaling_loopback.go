package easyp2p

// 信令的内存回环 adapter：同一进程内的多个会话经一个 LoopbackSignalHub 互相
// 投递，无真实 broker。它让回合同步、能力协商、交换失败/超时/取消路径获得
// 确定性注入测试面——这是信令 seam 坐实的另一半（真实 MQTT 是另一半）。

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// errLoopbackClosed 回环会话已关闭的哨兵错误。
var errLoopbackClosed = errors.New("loopback signal session closed")

// LoopbackSignalHub 把挂在它上面的信令会话连成一条进程内管道。
type LoopbackSignalHub struct {
	mu       sync.Mutex
	sessions []*loopbackSignalSession
}

// NewLoopbackSignalHub 创建空回环 hub。
func NewLoopbackSignalHub() *LoopbackSignalHub {
	return &LoopbackSignalHub{}
}

// NewSession 创建一个挂在 hub 上的信令会话（内存回环 adapter）。
func (h *LoopbackSignalHub) NewSession(ctx context.Context, logWriter io.Writer) (SignalingSession, error) {
	sctx, cancel := context.WithCancel(ctx)
	s := &loopbackSignalSession{
		hub:        h,
		ctx:        sctx,
		cancel:     cancel,
		subscribed: make(map[string]byte),
	}
	s.core = newSignalCore(sctx, s, logWriter, "[LOOP] ")

	h.mu.Lock()
	h.sessions = append(h.sessions, s)
	h.mu.Unlock()

	return s, nil
}

// loopbackSignalSession 是挂在 hub 上的回环信令会话（adapter 本体）。
type loopbackSignalSession struct {
	hub        *LoopbackSignalHub
	ctx        context.Context
	cancel     context.CancelFunc
	core       *signalCore
	mu         sync.Mutex
	closed     bool
	subscribed map[string]byte
}

var _ SignalingSession = (*loopbackSignalSession)(nil)
var _ signalTransport = (*loopbackSignalSession)(nil)

func (s *loopbackSignalSession) prepareTopic(ctx context.Context, topicSalt, sessionUid string) error {
	return s.core.prepareTopic(ctx, topicSalt, sessionUid)
}

func (s *loopbackSignalSession) exchange(ctx context.Context, exmode int, sendData, topicSalt, sessionUid string, timeout time.Duration, messageHandler func(string) (bool, error), preferredBrokerIndex int) (string, int, bool, error) {
	return s.core.exchange(ctx, exmode, sendData, topicSalt, sessionUid, timeout, messageHandler, preferredBrokerIndex)
}

func (s *loopbackSignalSession) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.cancel()
}

// deliver 把载荷投递给 hub 上订阅了该主题的其他会话；任一投递成功即视为
// 唯一逻辑 broker 投递成功。
func (s *loopbackSignalSession) deliver(topic, payload string) int {
	s.hub.mu.Lock()
	peers := append([]*loopbackSignalSession(nil), s.hub.sessions...)
	s.hub.mu.Unlock()

	sent := 0
	for _, peer := range peers {
		if peer == s {
			continue
		}
		peer.mu.Lock()
		_, subscribed := peer.subscribed[topic]
		peer.mu.Unlock()
		if !subscribed {
			continue
		}
		peer.core.dispatchMessage(topic, 0, payload)
		sent++
	}
	if sent > 0 {
		return 1
	}
	return 0
}

// --- signalTransport ---
// 回环只有单一逻辑投递通道：minSuccess/settleWindow/brokerIndex 等
// broker 相关参数在此没有对应物，一律忽略。

func (s *loopbackSignalSession) subscribeTopic(ctx context.Context, topic string, qos byte) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if cause := context.Cause(s.ctx); cause != nil {
		return context.Canceled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errLoopbackClosed
	}
	s.subscribed[topic] = qos
	return nil
}

func (s *loopbackSignalSession) publishTopic(ctx context.Context, topic string, qos byte, payload string, minSuccess int, settleWindow time.Duration) int {
	if cause := context.Cause(ctx); cause != nil {
		return 0
	}
	return s.deliver(topic, payload)
}

func (s *loopbackSignalSession) publishTopicPreferred(ctx context.Context, topic string, qos byte, payload string, brokerIndex int) int {
	if cause := context.Cause(ctx); cause != nil {
		return 0
	}
	return s.deliver(topic, payload)
}

func (s *loopbackSignalSession) onlineBrokers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0
	}
	return 1
}

func (s *loopbackSignalSession) totalBrokers() int { return 1 }

func (s *loopbackSignalSession) subscribedBrokers(topic string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.subscribed[topic]; ok && !s.closed {
		return 1
	}
	return 0
}
