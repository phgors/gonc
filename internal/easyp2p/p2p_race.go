package easyp2p

// 候选竞速：N 条候选路径、首条验证连接胜、败者带因取消。竞速协议的所有权在
// 库内——验证点是 Dial 返回之时（穿透函数的提交点在握手之后），调用方不再
// 反推库的内部握手相位，也不需要令牌注册表或阶段标记钩子。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/threatexpert/gonc/v3/internal/netx"
)

// ErrCandidateSuperseded 是竞速败者取消原因的哨兵，供 errors.Is 判定。
var ErrCandidateSuperseded = errors.New("P2P candidate superseded")

// CandidateSupersededError 是类型化的竞速取消原因：本候选被 Winner 指名的
// 路径取代，不再是字符串约定。
type CandidateSupersededError struct {
	Winner string
}

func (e *CandidateSupersededError) Error() string {
	return fmt.Sprintf("P2P candidate superseded by %s path", e.Winner)
}

func (e *CandidateSupersededError) Unwrap() error { return ErrCandidateSuperseded }

// RacePath 是一条参与竞速的候选路径。Dial 返回即视为已验证连接；
// Retry 为真时拨号失败按 raceRetryInterval 重试，否则该路径终局退出；
// Quiet 抑制重试日志；Close 在路径败出/被取消时收拢其未交付连接
// （Dial 以错误返回时连接清理由 Dial 自理）。
type RacePath[T any] struct {
	Name  string
	Dial  func(ctx context.Context) (T, error)
	Retry bool
	Quiet bool
	Close func(T)
}

// RaceWinner 是一次竞速交付：胜出路径名、其连接（或结果），以及收尾用的
// Cancel（停止整组竞速，幂等）。
type RaceWinner[T any] struct {
	Name   string
	Result T
	Cancel func()
}

// raceRetryInterval 是可重试路径失败后的重试间隔。
var raceRetryInterval = 10 * time.Second

// raceResult 是 worker 交付的单条结果：连接或终局错误。
type raceResult[T any] struct {
	path  RacePath[T]
	value T
	err   error
}

// raceGroup 是主动/被动竞速共用的单一实现：每条路径循环拨号；任一路径交付
// 连接时，其余路径的在途拨号以 *CandidateSupersededError 带因取消（路径本身
// 存活并立刻重试）。这取代了调用方侧的令牌注册表与握手边界谓词。
type raceGroup[T any] struct {
	ctx    context.Context
	logger *log.Logger

	// stopAfterDeliver 为真时（一次性竞速），worker 交付一条连接后即退出，
	// 避免胜者重复拨号误关已交付的连接。
	stopAfterDeliver bool

	mu       sync.Mutex
	inFlight map[string]context.CancelCauseFunc
}

// newRaceGroup 构造竞速组（inFlight 登记各路径在途拨号的取消函数）。
func newRaceGroup[T any](ctx context.Context, logger *log.Logger) *raceGroup[T] {
	return &raceGroup[T]{
		ctx:      ctx,
		logger:   logger,
		inFlight: make(map[string]context.CancelCauseFunc),
	}
}

// arm 登记路径本轮拨号的取消函数，并取消其上一轮的在途拨号。
func (g *raceGroup[T]) arm(name string, cancel context.CancelCauseFunc) {
	g.mu.Lock()
	previous := g.inFlight[name]
	g.inFlight[name] = cancel
	g.mu.Unlock()

	if previous != nil {
		previous(&CandidateSupersededError{Winner: name})
	}
}

// disarm 注销路径的在途拨号（拨号已自然结束）。
func (g *raceGroup[T]) disarm(name string, cancel context.CancelCauseFunc) {
	g.mu.Lock()
	if g.inFlight[name] != nil {
		delete(g.inFlight, name)
	}
	g.mu.Unlock()
}

// supersedeOthers 以类型化原因取消除胜者外全部在途拨号。
func (g *raceGroup[T]) supersedeOthers(winner string) {
	g.mu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(g.inFlight))
	for name, cancel := range g.inFlight {
		if name != winner {
			cancels = append(cancels, cancel)
			delete(g.inFlight, name)
		}
	}
	g.mu.Unlock()

	cause := &CandidateSupersededError{Winner: winner}
	for _, cancel := range cancels {
		cancel(cause)
	}
}

// isSuperseded 判断错误（或取消原因）是否为竞速被取代。
func isSuperseded(err error) bool {
	var superseded *CandidateSupersededError
	return errors.As(err, &superseded)
}

// run 是单条路径的 worker 主循环：拨号 → 被取代则立即重来 → 成功则交付
// → 失败按 Retry 决定重试或终局退出。
func (g *raceGroup[T]) run(path RacePath[T], results chan raceResult[T]) {
	for {
		if g.ctx.Err() != nil {
			return
		}
		attemptCtx, cancelAttempt := context.WithCancelCause(g.ctx)
		g.arm(path.Name, cancelAttempt)

		value, err := path.Dial(attemptCtx)

		g.disarm(path.Name, cancelAttempt)
		superseded := isSuperseded(err) || isSuperseded(context.Cause(attemptCtx))
		if superseded {
			// 在途拨号被取代：路径存活，立刻重新拨号。
			if path.Close != nil {
				path.Close(value)
			}
			cancelAttempt(nil)
			continue
		}
		cancelAttempt(nil)

		if err == nil {
			if g.ctx.Err() != nil {
				if path.Close != nil {
					path.Close(value)
				}
				return
			}
			select {
			case results <- raceResult[T]{path: path, value: value}:
				if g.stopAfterDeliver || g.ctx.Err() != nil {
					return
				}
				continue
			case <-g.ctx.Done():
				if path.Close != nil {
					path.Close(value)
				}
			}
			return
		}

		if g.ctx.Err() != nil {
			return
		}
		if !path.Retry {
			select {
			case results <- raceResult[T]{path: path, err: err}:
			case <-g.ctx.Done():
			}
			return
		}
		if !path.Quiet && g.logger != nil {
			g.logger.Printf("P2P path %s failed: %v\n", path.Name, err)
			g.logger.Printf("Will retry in %s...\n", raceRetryInterval)
		}
		if err := netx.WaitContext(g.ctx, raceRetryInterval); err != nil {
			return
		}
	}
}

// RaceCandidates 一次性竞速：并发启动全部路径，首条验证连接胜出（其余路径的
// 在途拨号带因取消、worker 停止），或全部路径终局失败时返回合并错误。
// 主动形态（首连接即胜）用它。
func RaceCandidates[T any](ctx context.Context, paths []RacePath[T], logger *log.Logger) (RaceWinner[T], error) {
	if len(paths) == 0 {
		return RaceWinner[T]{}, errors.New("no race paths provided")
	}

	groupCtx, cancelGroup := context.WithCancel(ctx)
	group := newRaceGroup[T](groupCtx, logger)
	group.stopAfterDeliver = true
	results := make(chan raceResult[T])
	var workers sync.WaitGroup
	workers.Add(len(paths))
	for _, path := range paths {
		path := path
		go func() {
			defer workers.Done()
			group.run(path, results)
		}()
	}
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(cancelGroup) }

	failures := make([]error, 0, len(paths))
	for {
		select {
		case <-ctx.Done():
			stop()
			workers.Wait()
			return RaceWinner[T]{}, ctx.Err()
		case result := <-results:
			if result.err != nil {
				failures = append(failures, result.err)
				if len(failures) == len(paths) {
					stop()
					workers.Wait()
					return RaceWinner[T]{}, errors.Join(failures...)
				}
				continue
			}
			if ctx.Err() != nil {
				if result.path.Close != nil {
					result.path.Close(result.value)
				}
				stop()
				workers.Wait()
				return RaceWinner[T]{}, ctx.Err()
			}

			// 胜者既定：先带因取消其余在途拨号（类型化原因可见），
			// 再整组停止；败者的迟来连接由各自 worker 关闭。
			group.supersedeOthers(result.path.Name)
			stop()
			workers.Wait()
			return RaceWinner[T]{
				Name:   result.path.Name,
				Result: result.value,
				Cancel: stop,
			}, nil
		}
	}
}

// ServeRace 持续竞速：路径持续拨号并交付连接，每次交付取消其余路径的在途
// 拨号（败者带因重试）；直到 ctx 结束或全部路径终局退出。被动形态（常驻
// 服务、多条连接）用它——与 RaceCandidates 共用同一竞速核心。
func ServeRace[T any](ctx context.Context, paths []RacePath[T], deliver func(RaceWinner[T]), logger *log.Logger) error {
	if len(paths) == 0 {
		return errors.New("no race paths provided")
	}

	groupCtx, cancelGroup := context.WithCancel(ctx)
	defer cancelGroup()
	group := newRaceGroup[T](groupCtx, logger)
	results := make(chan raceResult[T])
	var workers sync.WaitGroup
	workers.Add(len(paths))
	for _, path := range paths {
		path := path
		go func() {
			defer workers.Done()
			group.run(path, results)
		}()
	}

	failures := make([]error, 0, len(paths))
	for {
		select {
		case <-ctx.Done():
			workers.Wait()
			return ctx.Err()
		case result := <-results:
			if result.err != nil {
				failures = append(failures, result.err)
				if len(failures) == len(paths) {
					workers.Wait()
					return errors.Join(failures...)
				}
				continue
			}
			if ctx.Err() != nil {
				if result.path.Close != nil {
					result.path.Close(result.value)
				}
				workers.Wait()
				return ctx.Err()
			}
			group.supersedeOthers(result.path.Name)
			deliver(RaceWinner[T]{
				Name:   result.path.Name,
				Result: result.value,
				Cancel: cancelGroup,
			})
		}
	}
}
