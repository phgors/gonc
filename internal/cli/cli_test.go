package cli

import (
	"testing"
)

// TestExecuteDispatch 收缩阶段契约：只有 cobra 子命令树，旧 flag 入口退役。
func TestExecuteDispatch(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"bare shows help", nil, 0},
		{"p2p missing key", []string{"p2p"}, 1},
		{"legacy p2p flag rejected", []string{"-p2p", "Str0ngK3yA"}, 1},
		{"legacy listen rejected", []string{"-l", "1080"}, 1},
		{"unknown command rejected", []string{"telnet", "host", "23"}, 1},
		{"unknown subcommand under socks5", []string{"socks5", "relay"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Execute(tt.args); got != tt.want {
				t.Errorf("Execute(%v) = %d, want %d", tt.args, got, tt.want)
			}
		})
	}
}
