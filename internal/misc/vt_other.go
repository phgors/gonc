//go:build !windows
// +build !windows

package misc

// EnableVirtualTerminal 在非 Windows 平台为空操作（终端原生支持 ANSI 转义序列）。
func EnableVirtualTerminal() {}
