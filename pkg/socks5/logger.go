package socks5

// 日志构造器本地副本：pkg 层禁止 import internal（ADR-0006 依赖方向
// 不变式），而代理配置的日志格式依赖 internal/termout.NewLog 的短时间戳
// 语义，故内置逐字节等价的构造器（与 pkg/easyp2p/logger.go 同款策略）。
// 上游是各入口传入的 io.Writer；下游是标准库 log.Logger；不变量：输出
// 格式与 internal/termout.NewLog 完全一致，任何一侧改动须两边同步。

import (
	"fmt"
	"io"
	"log"
	"time"
)

// shortTimeWriter 在每次写入前追加 YYYYMMDD-HHMMSS 短时间戳，
// 与 internal/termout.ShortTimeWriter 对普通 writer 的行为一致。
type shortTimeWriter struct {
	w io.Writer
}

// Write 实现 io.Writer，拼接待写内容与短时间戳前缀。
func (s shortTimeWriter) Write(p []byte) (int, error) {
	return fmt.Fprintf(s.w, "%s %s", time.Now().Format("20060102-150405"), p)
}

// stdlibTimeFlags 是被短时间戳替代的标准库时间标志位集合。
const stdlibTimeFlags = log.Ldate | log.Ltime | log.Lmicroseconds

// newLog 构造带短时间戳前缀与 Lmsgprefix 的日志器，输出与
// internal/termout.NewLog 逐字节一致（pkg 包禁引 internal 的本地等价实现）。
func newLog(w io.Writer, tag string, flag int) *log.Logger {
	flag &^= stdlibTimeFlags
	flag |= log.Lmsgprefix
	return log.New(shortTimeWriter{w: w}, tag, flag)
}
