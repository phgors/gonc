package easyp2p

// 信令 seam：库内全部信令消费方（地址交换、回合同步、mqtt-wait 会合）经
// SignalingSession 窄接口访问信令；真实 MQTT 与确定性内存回环各有一个
// adapter，在 signalTransport 上分叉。等待方注册、消息分发、pending 重放、
// 发布风暴（burst + keep-alive）与超时/取消路径收回 signalCore 单一来源，
// 两个 adapter 不得各自为政。

import (
	"context"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/termout"
)

const (
	signalNoPreferredBroker = -1 // 无定向 broker（风暴发布到全部）
	// signalPublishSettleWindow 无定向发布时等待足够成功的收敛窗口。
	signalPublishSettleWindow = 500 * time.Millisecond
	// signalPublishPreferredWindow 定向发布（单 broker）的收敛窗口。
	signalPublishPreferredWindow = 800 * time.Millisecond
	// signalPublishKeepAlive 匹配成功后后台保活发布的持续时长。
	signalPublishKeepAlive = 5 * time.Second
	// signalPublishTickerInterval 保活发布的节奏。
	signalPublishTickerInterval = 2 * time.Second
)

// signalPublishBurstDelays 是交换开始时的发布风暴延迟表
// （200ms/800ms/2s 各补发一轮，对抗订阅尚未就绪的竞态）。
var signalPublishBurstDelays = []time.Duration{
	200 * time.Millisecond,
	800 * time.Millisecond,
	2 * time.Second,
}

// SignalingSession 是信令操作的窄接口：订阅主题、发布载荷、带因等待匹配消息。
type SignalingSession interface {
	// prepareTopic 订阅 topicSalt+sessionUid 派生的信令主题（幂等）。
	prepareTopic(ctx context.Context, topicSalt, sessionUid string) error
	// exchange 发布载荷并按 exmode 语义等待匹配消息；返回收到的消息、
	// 完成投递的 broker 序号、以及是否需要继续后台保活发布。
	exchange(ctx context.Context, exmode int, sendData, topicSalt, sessionUid string, timeout time.Duration, messageHandler func(string) (bool, error), preferredBrokerIndex int) (recvData string, recvIndex int, keepAlive bool, err error)
	// Close 释放信令会话的全部底层资源。
	Close()
}

// signalTransport 是两个 adapter 的分叉点：订阅与发布的原始传输。
type signalTransport interface {
	subscribeTopic(ctx context.Context, topic string, qos byte) error
	publishTopic(ctx context.Context, topic string, qos byte, payload string, minSuccess int, settleWindow time.Duration) int
	publishTopicPreferred(ctx context.Context, topic string, qos byte, payload string, brokerIndex int) int
	onlineBrokers() int
	totalBrokers() int
	subscribedBrokers(topic string) int
}

// signalRecvPayload 是一条到达的信令消息及其 broker 序号。
type signalRecvPayload struct {
	data  string
	index int
}

// signalWaiter 是一次 exchange 的等待方：自过滤载荷、匹配判定与结果通道。
type signalWaiter struct {
	selfPayload string
	handler     func(string) (bool, error)
	recvCh      chan signalRecvPayload
	errCh       chan error
}

// signalCore 是信令编排的单一来源：等待方注册、消息分发与 pending 重放、
// 发布风暴节奏（burst 延迟表 + 2s 保活 ticker）、超时与取消语义。
type signalCore struct {
	ctx       context.Context
	transport signalTransport
	logger    *log.Logger

	mu      sync.Mutex
	waiters map[string]map[*signalWaiter]struct{}
	pending map[string]signalRecvPayload
}

// newSignalCore 构造信令编排核心（prefix 为日志前缀，如 "[MQTT] "）。
func newSignalCore(ctx context.Context, transport signalTransport, logWriter io.Writer, prefix string) *signalCore {
	if logWriter == nil {
		logWriter = io.Discard
	}
	return &signalCore{
		ctx:       ctx,
		transport: transport,
		logger:    termout.NewLog(logWriter, prefix, log.LstdFlags|log.Lmsgprefix),
		waiters:   make(map[string]map[*signalWaiter]struct{}),
		pending:   make(map[string]signalRecvPayload),
	}
}

// prepareTopic 订阅 salt+uid 派生的信令主题（转发给具体传输）。
func (c *signalCore) prepareTopic(ctx context.Context, topicSalt, sessionUid string) error {
	return c.transport.subscribeTopic(ctx, topicFromSaltAndSessionUid(ctx, topicSalt, sessionUid), 1)
}

// addWaiter 注册等待方并重放该主题的 pending 消息（先到后订阅不丢消息）；
// 返回注销函数。
func (c *signalCore) addWaiter(topic string, waiter *signalWaiter) func() {
	c.mu.Lock()
	if c.waiters[topic] == nil {
		c.waiters[topic] = make(map[*signalWaiter]struct{})
	}
	c.waiters[topic][waiter] = struct{}{}
	pending, hasPending := c.pending[topic]
	delete(c.pending, topic)
	c.mu.Unlock()

	if hasPending {
		c.deliverMessage(waiter, topic, pending.index, pending.data)
	}

	return func() {
		c.mu.Lock()
		if waiters := c.waiters[topic]; waiters != nil {
			delete(waiters, waiter)
			if len(waiters) == 0 {
				delete(c.waiters, topic)
			}
		}
		c.mu.Unlock()
	}
}

// dispatchMessage 把到达的消息分发给主题的全部等待方；无等待方时
// 存入 pending 供后到的等待方重放。
func (c *signalCore) dispatchMessage(topic string, index int, data string) {
	c.mu.Lock()
	waitersMap := c.waiters[topic]
	waiters := make([]*signalWaiter, 0, len(waitersMap))
	for waiter := range waitersMap {
		waiters = append(waiters, waiter)
	}
	if len(waiters) == 0 {
		if c.pending == nil {
			c.pending = make(map[string]signalRecvPayload)
		}
		c.pending[topic] = signalRecvPayload{data: data, index: index}
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()

	for _, waiter := range waiters {
		c.deliverMessage(waiter, topic, index, data)
	}
}

// deliverMessage 投递单条消息：过滤自己的回声，handler 判定不匹配即
// 丢弃，匹配则送入等待方通道（非阻塞，等待方只收第一条）。
func (c *signalCore) deliverMessage(waiter *signalWaiter, topic string, index int, data string) {
	if data == waiter.selfPayload {
		return
	}
	if waiter.handler != nil {
		ok, err := waiter.handler(data)
		if err != nil {
			select {
			case waiter.errCh <- fmt.Errorf("handling message error from broker %d on topic %s: %w", index, topic, err):
			default:
			}
			return
		}
		if !ok {
			return
		}
	}
	select {
	case waiter.recvCh <- signalRecvPayload{data: data, index: index}:
	default:
	}
}

// exchange 是信令交换的编排核心：订阅 → 按形态发布（burst 风暴 + 保活
// ticker 的后台发布器）→ 等待匹配消息或超时/取消。
//
// 上游: MQTT_SecureExchangeWithSession（加密交换）与各 adapter 的 exchange
// 下游: signalTransport.subscribeTopic/publishTopic · addWaiter/dispatchMessage
// 不变量: 自载荷一律过滤（多 broker 回声不误配）；匹配成功后仍保活发布
//
//	keepAlive 时长，让慢一拍的对端也能收到
func (c *signalCore) exchange(ctx context.Context, exmode int, sendData, topicSalt, sessionUid string, timeout time.Duration, messageHandler func(string) (bool, error), preferredBrokerIndex int) (recvData string, recvIndex int, keepAlive bool, err error) {
	var qos byte = 1
	topic := topicFromSaltAndSessionUid(ctx, topicSalt, sessionUid)
	parentCtx := ctx
	if cause := context.Cause(parentCtx); cause != nil {
		return "", -1, false, cause
	}

	exchangeCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	if exmode != exmodePublishOnly {
		if err := c.transport.subscribeTopic(exchangeCtx, topic, qos); err != nil {
			return "", -1, false, err
		}
	}
	if cause := context.Cause(parentCtx); cause != nil {
		return "", -1, false, cause
	}
	stopPublish := make(chan struct{})
	var stopPublishOnce sync.Once
	stopPublisher := func() {
		stopPublishOnce.Do(func() {
			close(stopPublish)
		})
	}

	startBackgroundPublisher := func() {
		go func() {
			for _, delay := range signalPublishBurstDelays {
				timer := time.NewTimer(delay)
				select {
				case <-stopPublish:
					timer.Stop()
					return
				case <-c.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					c.transport.publishTopic(c.ctx, topic, qos, sendData, 1, 0)
				}
			}

			ticker := time.NewTicker(signalPublishTickerInterval)
			defer ticker.Stop()
			for {
				select {
				case <-stopPublish:
					return
				case <-c.ctx.Done():
					return
				case <-ticker.C:
					c.transport.publishTopic(c.ctx, topic, qos, sendData, 1, 0)
				}
			}
		}()
	}

	stopPublisherAfter := func(delay time.Duration) {
		go func() {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
				stopPublisher()
			case <-c.ctx.Done():
				stopPublisher()
			}
		}()
	}

	var waiter *signalWaiter
	var removeWaiter func()
	if exmode != exmodePublishOnly {
		waiter = &signalWaiter{
			selfPayload: sendData,
			handler:     messageHandler,
			recvCh:      make(chan signalRecvPayload, 1),
			errCh:       make(chan error, 1),
		}
		removeWaiter = c.addWaiter(topic, waiter)
		defer removeWaiter()
	}

	switch exmode {
	case EXMODE_waitOnly:
	case exmodePublishOnly:
		success := c.transport.publishTopicPreferred(exchangeCtx, topic, qos, sendData, preferredBrokerIndex)
		if success == 0 {
			success = c.transport.publishTopic(exchangeCtx, topic, qos, sendData, 1, signalPublishSettleWindow)
		}
		if success == 0 {
			return "", -1, false, fmt.Errorf("failed to publish signaling reply")
		}
		startBackgroundPublisher()
		stopPublisherAfter(signalPublishKeepAlive)
		return "", preferredBrokerIndex, true, nil
	default:
		c.transport.publishTopic(exchangeCtx, topic, qos, sendData, 1, 0)
		startBackgroundPublisher()
	}

	select {
	case r := <-waiter.recvCh:
		if exmode != EXMODE_waitOnly {
			c.transport.publishTopic(c.ctx, topic, qos, sendData, 1, 0)
			stopPublisherAfter(signalPublishKeepAlive)
			keepAlive = true
		} else {
			stopPublisher()
		}
		return r.data, r.index, keepAlive, nil
	case err := <-waiter.errCh:
		stopPublisher()
		return "", -1, false, err
	case <-exchangeCtx.Done():
		stopPublisher()
		if cause := context.Cause(parentCtx); cause != nil {
			return "", -1, false, cause
		}
		return "", -1, false, fmt.Errorf("timeout waiting for remote data exchange on topic %s (brokers=%d/%d subscribed=%d)", topic, c.transport.onlineBrokers(), c.transport.totalBrokers(), c.transport.subscribedBrokers(topic))
	case <-c.ctx.Done():
		stopPublisher()
		if cause := context.Cause(parentCtx); cause != nil {
			return "", -1, false, cause
		}
		return "", -1, false, fmt.Errorf("signaling session closed")
	}
}
