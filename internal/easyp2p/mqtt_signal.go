package easyp2p

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// mqttSignalRecvPayload 兼容旧命名的到达消息（data + broker 序号）。
type mqttSignalRecvPayload struct {
	data  string
	index int
}

// mqttSignalWaiter 兼容旧命名的等待方（结构同 signalWaiter）。
type mqttSignalWaiter struct {
	selfPayload string
	handler     func(string) (bool, error)
	recvCh      chan mqttSignalRecvPayload
	errCh       chan error
}

// mqttSignalClient 是一个已连上的 broker 客户端及其在清单中的序号。
type mqttSignalClient struct {
	client mqtt.Client
	index  int
}

// waitMQTTTokenContext 把 paho 的 token 等待接入 ctx 取消域。
func waitMQTTTokenContext(ctx context.Context, token mqtt.Token) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	select {
	case <-token.Done():
		return token.Error()
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// MQTTSignalSession 是信令的真实 MQTT adapter：管理 broker 连接的建立与
// 重连、主题重订阅与发布；等待/风暴编排来自嵌入的 signalCore（seam 之上的
// 单一来源），不在此重复实现。
type MQTTSignalSession struct {
	core *signalCore

	ctx    context.Context
	cancel context.CancelFunc

	brokers  []string
	clientID string
	localIP  string

	mu            sync.Mutex
	clients       []mqttSignalClient
	allClients    []mqtt.Client
	subscriptions map[string]byte
	subscribed    map[string]map[int]struct{}
	loggedSubs    map[string]struct{}
	closed        bool
}

var _ SignalingSession = (*MQTTSignalSession)(nil)
var _ signalTransport = (*MQTTSignalSession)(nil)

// NewMQTTSignalSession 以会话设置中的 broker 清单建立信令会话。
func NewMQTTSignalSession(ctx context.Context, clientID, localIP string, logWriter io.Writer) (*MQTTSignalSession, error) {
	return newMQTTSignalSession(ctx, SessionSettingsFromContext(ctx).MQTTBrokerServers, clientID, localIP, logWriter)
}

// newMQTTSignalSession 并发连接全部 broker：任一就绪即认为会话可用
// （全部失败才报错），其余连接在后台继续重试。
func newMQTTSignalSession(ctx context.Context, brokerServers []string, clientID, localIP string, logWriter io.Writer) (*MQTTSignalSession, error) {
	if len(brokerServers) == 0 {
		return nil, fmt.Errorf("no MQTT broker servers configured")
	}
	if clientID == "" {
		clientID = MQTT_GenerateClientID(TopicDesc_Signal, "mqtt-signal-session", 0)
	}

	if logWriter == nil {
		logWriter = io.Discard
	}

	sctx, cancel := context.WithCancel(ctx)
	s := &MQTTSignalSession{
		ctx:           sctx,
		cancel:        cancel,
		brokers:       append([]string(nil), brokerServers...),
		clientID:      clientID,
		localIP:       localIP,
		subscriptions: make(map[string]byte),
		subscribed:    make(map[string]map[int]struct{}),
		loggedSubs:    make(map[string]struct{}),
	}
	s.core = newSignalCore(sctx, s, logWriter, "[MQTT] ")

	ready := make(chan struct{}, 1)
	fail := make(chan struct{}, len(brokerServers))

	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
	}
	if localIP != "" {
		if ip := net.ParseIP(localIP); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}

	for i, server := range brokerServers {
		serverURL, q, _ := ParseMQTTServerV3(server)
		go s.connectBroker(serverURL, q, i, dialer, ready, fail)
	}

	successOrAllFail := make(chan struct{})
	go func() {
		failCount := 0
		for {
			select {
			case <-ready:
				successOrAllFail <- struct{}{}
				return
			case <-fail:
				failCount++
				if failCount == len(brokerServers) {
					successOrAllFail <- struct{}{}
					return
				}
			case <-sctx.Done():
				return
			}
		}
	}()

	select {
	case <-successOrAllFail:
	case <-sctx.Done():
	}

	if len(s.clientsSnapshot()) == 0 {
		s.Close()
		return nil, fmt.Errorf("failed to connect to any MQTT broker")
	}
	return s, nil
}

// connectBroker 连接单个 broker（自动重连 + TLS 可选），连上后重放
// 全部已登记订阅并上报就绪。
func (s *MQTTSignalSession) connectBroker(brokerAddr string, qvals url.Values, index int, dialer *net.Dialer, ready, fail chan<- struct{}) {
	select {
	case <-s.ctx.Done():
		return
	default:
	}

	opts := mqtt.NewClientOptions().
		AddBroker(brokerAddr).
		SetClientID(s.clientID).
		SetConnectTimeout(5 * time.Second).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(3 * time.Second).
		SetDialer(dialer)

	var tlsConfig *tls.Config
	insecure := false
	if qvals.Get("insecure") == "1" || qvals.Get("insecure") == "true" {
		insecure = true
	}
	if qvals.Get("_scheme") == "tls" || qvals.Get("_scheme") == "ssl" {
		tlsConfig = &tls.Config{
			InsecureSkipVerify: insecure,
		}
		if !insecure && net.ParseIP(qvals.Get("_host")) == nil {
			tlsConfig.ServerName = qvals.Get("_host")
		}
		if serverName := qvals.Get("servername"); serverName != "" {
			tlsConfig.ServerName = serverName
		}
	}
	if tlsConfig != nil {
		opts.SetTLSConfig(tlsConfig)
	}

	opts.OnConnect = func(c mqtt.Client) {
		if s.ctx.Err() != nil {
			return
		}
		s.resubscribeClient(c, index)
	}

	client := mqtt.NewClient(opts)
	s.mu.Lock()
	s.allClients = append(s.allClients, client)
	s.mu.Unlock()

	if err := waitMQTTTokenContext(s.ctx, client.Connect()); err != nil {
		select {
		case fail <- struct{}{}:
		case <-s.ctx.Done():
		}
		return
	}

	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		client.Disconnect(250)
		return
	}
	s.clients = append(s.clients, mqttSignalClient{client: client, index: index})
	topics := make(map[string]byte, len(s.subscriptions))
	for topic, qos := range s.subscriptions {
		topics[topic] = qos
	}
	s.mu.Unlock()

	s.core.logger.Printf("broker connected: %s (%d/%d)\n", brokerAddr, index+1, len(s.brokers))
	for topic, qos := range topics {
		s.subscribeClient(s.ctx, client, index, topic, qos)
	}

	select {
	case ready <- struct{}{}:
	case <-s.ctx.Done():
	}
}

// Close 关闭会话：断开全部 broker 连接（优雅退出窗口 250ms，
// 上下文已取消则立即断开）。
func (s *MQTTSignalSession) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	quiesce := uint(250)
	if s.ctx.Err() != nil {
		quiesce = 0
	}
	s.cancel()
	allClients := append([]mqtt.Client(nil), s.allClients...)
	s.mu.Unlock()

	for _, c := range allClients {
		c.Disconnect(quiesce)
	}
}

// clientsSnapshot 取当前在线 broker 客户端的快照。
func (s *MQTTSignalSession) clientsSnapshot() []mqttSignalClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]mqttSignalClient, len(s.clients))
	copy(out, s.clients)
	return out
}

// resubscribeClient 在（重）连接成功后重放该 broker 的全部订阅。
func (s *MQTTSignalSession) resubscribeClient(c mqtt.Client, index int) {
	s.mu.Lock()
	topics := make(map[string]byte, len(s.subscriptions))
	for topic, qos := range s.subscriptions {
		topics[topic] = qos
	}
	s.mu.Unlock()

	for topic, qos := range topics {
		s.subscribeClient(s.ctx, c, index, topic, qos)
	}
}

// brokerName 取 broker 的展示名（带序号兜底）。
func (s *MQTTSignalSession) brokerName(index int) string {
	if index < 0 || index >= len(s.brokers) {
		return fmt.Sprintf("broker#%d", index)
	}
	broker, _, err := ParseMQTTServerV3(s.brokers[index])
	if err != nil {
		return s.brokers[index]
	}
	return broker
}

// markSubscribed 登记（topic × broker）的订阅成功关系。
func (s *MQTTSignalSession) markSubscribed(topic string, index int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subscribed[topic] == nil {
		s.subscribed[topic] = make(map[int]struct{})
	}
	s.subscribed[topic][index] = struct{}{}
}

// subscribedCount 统计某主题已订阅成功的 broker 数。
func (s *MQTTSignalSession) subscribedCount(topic string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subscribed[topic])
}

func (s *MQTTSignalSession) onlineBrokers() int {
	return len(s.clientsSnapshot())
}

func (s *MQTTSignalSession) totalBrokers() int {
	return len(s.brokers)
}

func (s *MQTTSignalSession) subscribedBrokers(topic string) int {
	return s.subscribedCount(topic)
}

// --- SignalingSession（委托给共享编排 core）---

func (s *MQTTSignalSession) prepareTopic(ctx context.Context, topicSalt, sessionUid string) error {
	return s.core.prepareTopic(ctx, topicSalt, sessionUid)
}

func (s *MQTTSignalSession) exchange(ctx context.Context, exmode int, sendData, topicSalt, sessionUid string, timeout time.Duration, messageHandler func(string) (bool, error), preferredBrokerIndex int) (string, int, bool, error) {
	return s.core.exchange(ctx, exmode, sendData, topicSalt, sessionUid, timeout, messageHandler, preferredBrokerIndex)
}

// --- signalTransport（真实 MQTT 传输）---

// subscribeTopic 在全部在线 broker 上订阅主题（至少一个成功才登记）。
func (s *MQTTSignalSession) subscribeTopic(ctx context.Context, topic string, qos byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("MQTT signal session closed")
	}
	s.subscriptions[topic] = qos
	clients := make([]mqttSignalClient, len(s.clients))
	copy(clients, s.clients)
	s.mu.Unlock()

	success := 0
	for _, client := range clients {
		if s.subscribeClient(ctx, client.client, client.index, topic, qos) {
			success++
		}
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if success == 0 {
		s.mu.Lock()
		delete(s.subscriptions, topic)
		delete(s.subscribed, topic)
		delete(s.loggedSubs, topic)
		s.mu.Unlock()
		return fmt.Errorf("failed to subscribe MQTT topic %s", topic)
	}
	s.mu.Lock()
	_, logged := s.loggedSubs[topic]
	if !logged {
		s.loggedSubs[topic] = struct{}{}
	}
	s.mu.Unlock()
	if !logged {
		s.core.logger.Printf("subscribed topic %s via %d/%d brokers\n", topic, success, len(s.brokers))
	}
	return nil
}

// subscribeClient 在单个 broker 上订阅主题；消息进入 core 分发。
func (s *MQTTSignalSession) subscribeClient(ctx context.Context, c mqtt.Client, index int, topic string, qos byte) bool {
	token := c.Subscribe(topic, qos, func(_ mqtt.Client, msg mqtt.Message) {
		s.core.dispatchMessage(msg.Topic(), index, string(msg.Payload()))
	})
	ok := waitMQTTTokenContext(ctx, token) == nil
	if ok {
		s.markSubscribed(topic, index)
	}
	return ok
}

// publishAtLeastN 向全部客户端并发发布，按 minSuccess/settleWindow 决定
// 收敛时机，返回成功数。
func publishAtLeastN(ctx context.Context, clients []mqttSignalClient, topic string, qos byte, payload string, minSuccess int, settleWindow time.Duration) int {
	if len(clients) == 0 {
		return 0
	}
	if minSuccess <= 0 || minSuccess > len(clients) {
		minSuccess = len(clients)
	}

	var wg sync.WaitGroup
	successCh := make(chan struct{}, len(clients))

	for _, c := range clients {
		wg.Add(1)
		go func(client mqtt.Client) {
			defer wg.Done()
			token := client.Publish(topic, qos, false, payload)
			if waitMQTTTokenContext(ctx, token) == nil {
				select {
				case successCh <- struct{}{}:
				case <-ctx.Done():
				}
			}
		}(c.client)
	}

	go func() {
		wg.Wait()
		close(successCh)
	}()

	var timer <-chan time.Time
	var stopTimer func()
	if settleWindow > 0 {
		t := time.NewTimer(settleWindow)
		timer = t.C
		stopTimer = func() {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
	} else {
		stopTimer = func() {}
	}
	defer stopTimer()

	count := 0
	for {
		select {
		case _, ok := <-successCh:
			if !ok {
				return count
			}
			count++
			if settleWindow <= 0 && count >= minSuccess {
				return count
			}
		case <-timer:
			return count
		case <-ctx.Done():
			return count
		}
	}
}

// publishTopic 风暴发布到全部在线 broker。
func (s *MQTTSignalSession) publishTopic(ctx context.Context, topic string, qos byte, payload string, minSuccess int, settleWindow time.Duration) int {
	return publishAtLeastN(ctx, s.clientsSnapshot(), topic, qos, payload, minSuccess, settleWindow)
}

// publishTopicPreferred 定向发布到指定序号的 broker（未命中返回 0）。
func (s *MQTTSignalSession) publishTopicPreferred(ctx context.Context, topic string, qos byte, payload string, preferredBrokerIndex int) int {
	if preferredBrokerIndex < 0 {
		return 0
	}
	clients := s.clientsSnapshot()
	preferredClients := make([]mqttSignalClient, 0, 1)
	for _, client := range clients {
		if client.index == preferredBrokerIndex {
			preferredClients = append(preferredClients, client)
		}
	}
	success := publishAtLeastN(ctx, preferredClients, topic, qos, payload, 1, signalPublishPreferredWindow)
	if success > 0 {
		s.core.logger.Printf("published topic %s via preferred broker %s\n", topic, s.brokerName(preferredBrokerIndex))
	} else {
		s.core.logger.Printf("preferred broker publish missed for topic %s via %s\n", topic, s.brokerName(preferredBrokerIndex))
	}
	return success
}
