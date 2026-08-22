//go:build windows
// +build windows

package termout

import (
	"os"

	"golang.org/x/sys/windows"
)

// EnableVirtualTerminal 在 Windows 控制台启用 ANSI 转义序列处理。
func EnableVirtualTerminal() {
	enableVirtualTerminalFor(os.Stdout)
	enableVirtualTerminalFor(os.Stderr)
}

func enableVirtualTerminalFor(file *os.File) {
	console := windows.Handle(file.Fd())

	// Variable to store the original console mode
	var originalMode uint32

	// Get the current console mode
	if err := windows.GetConsoleMode(console, &originalMode); err == nil {
		if originalMode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
			return
		}
		// Set the new console mode with ENABLE_VIRTUAL_TERMINAL_PROCESSING added
		windows.SetConsoleMode(console, originalMode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	}
}
