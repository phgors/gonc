package apps

import (
	"os"
	"os/signal"
	"syscall"
)

// ensureSignalHandler 确保 Ctrl-C / SIGTERM 有确定的行为：
// 检测到信号被忽略（典型于 nohup 场景）时注册处理器，将其转为退出码。
func ensureSignalHandler() {
	if signal.Ignored(os.Interrupt) {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

		go func() {
			sig := <-sigCh
			exitCode := 1
			if sysSig, ok := sig.(syscall.Signal); ok {
				exitCode = 128 + int(sysSig)
			}
			os.Exit(exitCode)
		}()
	}
}
