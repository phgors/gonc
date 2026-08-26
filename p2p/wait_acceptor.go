package p2p

// 接纳器（acceptor）：会合等待侧的常驻组件。取代旧串行等待
// （MqttWaitSession 一次调用消费一个 SYN）：长生命周期信令会话上常驻
// 订阅 wait 主题，每个到达的 SYN 按对端标识（tid）认领并派生独立的
// 「回 ACK → 交调用方拨号」流水线；常驻性（keep-open 的等待侧语义）与
// 接纳并发度（MaxInFlight）在此正交。裁决记录见 docs/adr/0013。

import (
	"context"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/termout"
)

const (
	// waitAcceptorRoundTimeout 单轮等待 SYN 的窗口：超时只是空转心跳，
	// 与对端协商节奏无关（超时后原会话继续，不重建）。
	waitAcceptorRoundTimeout = 30 * time.Minute
	// waitAcceptorTidTTL tid 去重缓存的存活时长：须覆盖呼叫端收到 ACK 后
	// 的 5 秒保活发布与 15 秒会合窗口内的同 tid 重发，晚到副本只幂等回
	// ACK、不再建流水线。
	waitAcceptorTidTTL = 60 * time.Second
	// waitAcceptorReconnectDelay 信令会话失败后的重建退避。
	waitAcceptorReconnectDelay = 10 * time.Second
	// waitAcceptorSeenPruneLen seen 缓存触发惰性剪枝的长度阈值。
	waitAcceptorSeenPruneLen = 4096
)

// WaitAcceptorConfig 接纳器的全部输入。
type WaitAcceptorConfig struct {
	SessionUID string // 会话密钥（wait 主题与信令加密的派生原料）
	Salt       string // 会合主题派生的 salt 输入（空串取 DefaultSalt，与呼叫侧一致才会合）
	LocalIP    string // 连 MQTT broker 的源地址（ip-only，可空）
	LogWriter  io.Writer
	// MaxInFlight 同时在飞的接纳流水线上限（<=0 取 16）；超限的 SYN 直接
	// 丢弃且不记去重缓存——呼叫端 15 秒窗口内的同 tid 重发可在空位后补上。
	MaxInFlight int
	// SingleAdmission 单发形态（裸 --wait）：首个认领后即停止接纳，
	// 在飞流水线照常跑完。
	SingleAdmission bool
	// NewSignal 信令源工厂：接纳器按需调用（初次与断线重建各一次）；
	// nil 时生产行为自建真 MQTT 会话。测试注入回环 adapter 即可驱动。
	NewSignal func(ctx context.Context, logWriter io.Writer) (SignalingSession, error)
	// PeerDial 为已认领的对端在共享信令会话上完成拨号（打洞与安全协商
	// 由调用方定义）；tid 兼作配对 topic 的 salt 原料。返回后并发额度释放。
	PeerDial func(ctx context.Context, tid string, signal SignalingSession)
}

// WaitAcceptor 常驻接纳器：accept 循环 + 认领簿 + 派生流水线。
//
// 上游: apps/p2p_orchestration.go · runWaitAcceptorSession（等待侧编排）
// 下游: mQTT_SecureExchangeWithSession / mqttSecurePublishWithSession
// 不变量: 同一 tid 至多一条流水线存活；重复 SYN 只幂等重发 ACK；
//
//	信令会话由接纳器独占持有，Close 前保持打开
type WaitAcceptor struct {
	cfg    WaitAcceptorConfig
	logger *log.Logger
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	topicSalt string

	pipes sync.WaitGroup // 在飞流水线（含 ACK 重发）追踪，关停顺序的依据

	mu       sync.Mutex
	seen     map[string]time.Time // tid → 最近认领时刻（TTL 去重，含已完成）
	inFlight int                  // 在飞流水线计数（<= MaxInFlight）
}

// StartWaitAcceptor 构造并启动接纳器：建首份信令会话后 accept 循环入飞。
func StartWaitAcceptor(ctx context.Context, cfg WaitAcceptorConfig) (*WaitAcceptor, error) {
	if cfg.MaxInFlight <= 0 {
		cfg.MaxInFlight = 16
	}
	logWriter := cfg.LogWriter
	if logWriter == nil {
		logWriter = io.Discard
	}
	if cfg.Salt == "" {
		cfg.Salt = DefaultSalt
	}
	actx, cancel := context.WithCancel(ctx)
	a := &WaitAcceptor{
		cfg:    cfg,
		logger: termout.NewLog(logWriter, "[MQTT] "),
		ctx:    actx,
		cancel: cancel,
		done:   make(chan struct{}),
		seen:   make(map[string]time.Time),
	}

	uid := deriveKeyForTopic(cfg.Salt, cfg.SessionUID)
	a.topicSalt = "nat-exchange-wait/" + uid

	signal, err := a.newSignalSession()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("wait acceptor: signal: %w", err)
	}
	settings := SessionSettingsFromContext(ctx)
	a.logger.Printf("Accepting peers on topic: %s across %d servers (max-in-flight=%d)\n",
		topicFromSaltAndSessionUid(ctx, a.topicSalt, cfg.SessionUID),
		len(settings.MQTTBrokerServers), cfg.MaxInFlight)

	go a.acceptLoop(signal)
	return a, nil
}

// Close 停止接纳并等 accept 循环退出；在飞流水线经 ctx 取消随行终止，
// 信令会话随即关闭（接纳器独占持有）。
func (a *WaitAcceptor) Close() {
	a.cancel()
	<-a.done
}

// newSignalSession 经工厂（注入）或生产自建取一份信令会话。
func (a *WaitAcceptor) newSignalSession() (SignalingSession, error) {
	if a.cfg.NewSignal != nil {
		return a.cfg.NewSignal(a.ctx, a.cfg.LogWriter)
	}
	clientID := mQTT_GenerateClientID(topicDesc_Signal, a.cfg.SessionUID, 0)
	return newMQTTSignalSessionFromSettings(a.ctx, clientID, a.cfg.LocalIP, a.cfg.LogWriter)
}

// acceptLoop 常驻等待 SYN：每轮 exchange 收一条 → 认领判定 → 派生流水线
// → 立即重入等待。轮间空档由信令内核的单槽 pending 兜底，丢弃的 SYN 由
// 呼叫端 2 秒节奏重发兜底。会话失败（超时除外）即关闭重建。
func (a *WaitAcceptor) acceptLoop(signal SignalingSession) {
	defer func() {
		// 信令会话必须等全部在飞流水线退出后再关：流水线的打洞/协商
		// 仍在共享会话上交换地址（Close 的 ctx 取消路径同样经此汇合）。
		a.pipes.Wait()
		signal.Close()
		close(a.done)
	}()

	filterSYN := func(data string) (bool, error) {
		if !strings.HasPrefix(data, "SYN@") {
			return false, nil
		}
		return true, nil
	}

	for {
		recvData, srvIndex, err := mQTT_SecureExchangeWithSession(
			a.ctx, signal, eXMODE_waitOnly, "", a.topicSalt, a.cfg.SessionUID, waitAcceptorRoundTimeout, filterSYN)
		if err != nil {
			if a.ctx.Err() != nil {
				return
			}
			// 超时是空转心跳：原会话继续；其余错误视为会话不健康，重建。
			if strings.Contains(err.Error(), "timeout waiting for remote data exchange") {
				continue
			}
			a.logger.Printf("Wait round failed: %v; rebuilding signal session\n", err)
			signal.Close()
			for {
				signal, err = a.newSignalSession()
				if err == nil {
					break
				}
				select {
				case <-a.ctx.Done():
					return
				case <-time.After(waitAcceptorReconnectDelay):
				}
				a.logger.Printf("Signal rebuild failed: %v; retrying\n", err)
			}
			continue
		}

		tid := strings.TrimPrefix(recvData, "SYN@")
		switch a.claim(tid) {
		case claimDuplicate:
			// 已认领过的 tid：呼叫端没收到 ACK（或收到后仍在保活重发），
			// 幂等重发 ACK，不建第二条流水线。
			a.pipes.Add(1)
			go func() {
				defer a.pipes.Done()
				a.publishACK(signal, tid, srvIndex)
			}()
		case claimDenied:
			// 超限丢弃：不回 ACK 也不记去重——呼叫端在会合窗口内重发，
			// 空位出现后同一 tid 即可补上。
		case claimAccepted:
			a.pipes.Add(1)
			go func() {
				defer a.pipes.Done()
				a.pipeline(signal, tid, srvIndex)
			}()
			if a.cfg.SingleAdmission {
				return
			}
		}
	}
}

// claimVerdict 认领判定结果。
type claimVerdict int

const (
	claimAccepted  claimVerdict = iota // 新 tid：已认领，占一个在飞额度
	claimDuplicate                     // 已认领过的 tid：幂等回 ACK 即可
	claimDenied                        // 超限：丢弃（不回 ACK、不入去重缓存）
)

// claim 认领判定（互斥内完成）：重复 tid 判 duplicate；超限判 denied 且
// 不入去重缓存（空位后呼叫端同 tid 重发须能补上）；新 tid 记 seen、占一
// 个在飞额度。
func (a *WaitAcceptor) claim(tid string) claimVerdict {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seen) >= waitAcceptorSeenPruneLen {
		now := time.Now()
		for t, at := range a.seen {
			if now.Sub(at) > waitAcceptorTidTTL {
				delete(a.seen, t)
			}
		}
	}
	if _, ok := a.seen[tid]; ok {
		return claimDuplicate
	}
	if a.inFlight >= a.cfg.MaxInFlight {
		a.logger.Printf("Admission denied for tid %s…: %d peers in flight\n", ShortTid(tid), a.inFlight)
		return claimDenied
	}
	a.seen[tid] = time.Now()
	a.inFlight++
	return claimAccepted
}

// release 流水线收尾：释放额度（tid 留在 seen 里直至 TTL，拦截晚到副本）。
func (a *WaitAcceptor) release(tid string) {
	a.mu.Lock()
	a.inFlight--
	a.mu.Unlock()
}

// pipeline 单个对端的接纳流水线：回 ACK → 交调用方 PeerDial。
func (a *WaitAcceptor) pipeline(signal SignalingSession, tid string, srvIndex int) {
	defer a.release(tid)
	if err := a.publishACK(signal, tid, srvIndex); err != nil {
		a.logger.Printf("Publish ACK for tid %s… failed: %v\n", ShortTid(tid), err)
		return
	}
	a.cfg.PeerDial(a.ctx, tid, signal)
}

// publishACK 在 wait 主题回 ACK@tid（定向到收到 SYN 的 broker）。
func (a *WaitAcceptor) publishACK(signal SignalingSession, tid string, srvIndex int) error {
	_, err := mqttSecurePublishWithSession(a.ctx, signal, "ACK@"+tid, a.topicSalt, a.cfg.SessionUID, 15*time.Second, srvIndex)
	return err
}

// ShortTid 取 tid 可读短形（salt 前 6 字符）供日志与进度前缀使用。
func ShortTid(tid string) string {
	if len(tid) <= 6 {
		return tid
	}
	return tid[:6]
}
