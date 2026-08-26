package netx

import (
	"context"
	"net"
	"testing"
)

// DialRace 的无 socket 首测：地址迷你语言解析确定性钉死；TCP 竞速经
// 注入拨号器（DialContextFunc seam）验证赢家选拔。

func TestParseRaceAddress(t *testing.T) {
	tests := []struct {
		name     string
		address  string
		wantHost string
		wantPort []string
		wantErr  bool
	}{
		{"单端口", "1.2.3.4:80", "1.2.3.4", []string{"80"}, false},
		{"多端口", "stun.example.com:3478?443?19302", "stun.example.com", []string{"3478", "443", "19302"}, false},
		{"缺端口", "1.2.3.4", "", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, ports, err := parseRaceAddress(tt.address)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("期望报错, got %s %v", host, ports)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if host != tt.wantHost || len(ports) != len(tt.wantPort) {
				t.Fatalf("got %s %v, want %s %v", host, ports, tt.wantHost, tt.wantPort)
			}
			for i := range ports {
				if ports[i] != tt.wantPort[i] {
					t.Fatalf("端口 %d: got %s want %s", i, ports[i], tt.wantPort[i])
				}
			}
		})
	}
}

// fakeRaceDialer 按「端口→结果」脚本拨号；成功项返回管道端。
func fakeRaceDialer(successPort string) (DialContextFunc, *string) {
	var winner string
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		if port == successPort {
			winner = address
			c1, _ := net.Pipe()
			return c1, nil
		}
		return nil, &net.OpError{Op: "dial", Err: errFakeRefused}
	}, &winner
}

type fakeRefusedErr struct{}

func (fakeRefusedErr) Error() string   { return "fake refused" }
func (fakeRefusedErr) Temporary() bool { return false }

var errFakeRefused = fakeRefusedErr{}

// TestDialRaceTCPPicksFirstSuccess 三端口竞速，唯一可达端胜出。
func TestDialRaceTCPPicksFirstSuccess(t *testing.T) {
	dialer, winner := fakeRaceDialer("443")
	conn, err := DialRace(context.Background(), "tcp", "192.0.2.1:3478?443?19302", dialer)
	if err != nil {
		t.Fatalf("DialRace: %v", err)
	}
	defer conn.Close()
	if *winner != "192.0.2.1:443" {
		t.Fatalf("赢家 = %q, want 192.0.2.1:443", *winner)
	}
}

// TestDialRaceAllFail 全部端口失败即报错。
func TestDialRaceAllFail(t *testing.T) {
	dialer, _ := fakeRaceDialer("9999") // 无端口命中
	if _, err := DialRace(context.Background(), "tcp", "192.0.2.1:1?2?3", dialer); err == nil {
		t.Fatal("全部失败应报错")
	}
}
