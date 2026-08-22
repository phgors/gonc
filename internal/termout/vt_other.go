//go:build !windows
// +build !windows

package termout

// EnableVirtualTerminal 在非 Windows 平台为空操作（终端原生支持 ANSI 转义序列）。
func EnableVirtualTerminal() {}
