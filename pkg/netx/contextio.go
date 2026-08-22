package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// WaitContext 等待 delay 时长；期间 ctx 结束则提前返回其错误。
func WaitContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ReadFullWithContext 精确读满 len(buf)：以临时读超时轮询 ctx（连接
// 支持超时时取消延迟上界为 pollInterval）。返回前清除读超时，不保留
// 调用方此前设置的超时。
func ReadFullWithContext(ctx context.Context, conn net.Conn, buf []byte, timeout, pollInterval time.Duration) (int, error) {
	return transferFullWithContext(ctx, buf, timeout, pollInterval, conn.SetReadDeadline, conn.Read)
}

// WriteFullWithContext 精确写满 len(buf)：轮询语义同 ReadFullWithContext。
func WriteFullWithContext(ctx context.Context, conn net.Conn, buf []byte, timeout, pollInterval time.Duration) (int, error) {
	return transferFullWithContext(ctx, buf, timeout, pollInterval, conn.SetWriteDeadline, conn.Write)
}

// transferFullWithContext 是读写共用的精确传输循环：每次以
// min(pollInterval, 剩余超时, ctx 截止) 设临时超时推进，超时类错误
// 在总超时内继续重试。
func transferFullWithContext(
	ctx context.Context,
	buf []byte,
	timeout time.Duration,
	pollInterval time.Duration,
	setDeadline func(time.Time) error,
	transfer func([]byte) (int, error),
) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if pollInterval <= 0 {
		return 0, fmt.Errorf("invalid I/O poll interval: %s", pollInterval)
	}

	deadline := time.Now().Add(timeout)
	total := 0
	defer func() { _ = setDeadline(time.Time{}) }()

	for total < len(buf) {
		if err := ctx.Err(); err != nil {
			return total, err
		}

		now := time.Now()
		if !now.Before(deadline) {
			return total, context.DeadlineExceeded
		}

		operationDeadline := now.Add(pollInterval)
		if operationDeadline.After(deadline) {
			operationDeadline = deadline
		}
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(operationDeadline) {
			operationDeadline = ctxDeadline
		}
		if err := setDeadline(operationDeadline); err != nil {
			return total, err
		}

		n, err := transfer(buf[total:])
		total += n
		if err == nil {
			if n == 0 {
				return total, io.ErrNoProgress
			}
			continue
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return total, ctxErr
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			continue
		}
		return total, err
	}

	return total, nil
}
