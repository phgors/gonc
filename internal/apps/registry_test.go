package apps

// 10 号票守护测试：注册一个假内置应用——一个文件 + 一行注册，
// 预初始化、连接分发、帮助输出三条链路全部经同一注册表生效，
// 证明新增内置应用的扩展成本恒定。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

type fakeAppConfig struct {
	args []string
}

type fakeAppSpawnRecord struct {
	config   *fakeAppConfig
	pipeConn *netx.PipeConn
}

var fakeAppSpawns = make(chan fakeAppSpawnRecord, 1)

func init() {
	// 一行注册：此处不改动 nc.go 的任何分发/预初始化/帮助代码。
	registerBuiltinApp(&BuiltinApp{
		Name: ":fake",
		Configure: func(ncconfig *AppNetcatConfig, args []string) error {
			if len(args) > 0 && args[0] == "boom" {
				return errors.New("fake configure failure")
			}
			ncconfig.runAppConfig = &fakeAppConfig{args: args}
			return nil
		},
		Spawn: func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats) {
			fakeAppSpawns <- fakeAppSpawnRecord{
				config:   ncconfig.runAppConfig.(*fakeAppConfig),
				pipeConn: pipeConn,
			}
		},
		Usage: func(w io.Writer) { io.WriteString(w, ":fake usage for test\n") },
	})
}

// TestBuiltinRegistryFakeAppPreinit 预初始化链路：
// -e ":fake <args>" 经注册表把选中的席位与应用配置挂到会话上。
func TestBuiltinRegistryFakeAppPreinit(t *testing.T) {
	config, err := AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-e", ":fake hello world",
		"-x", "socks5://127.0.0.1:1080",
		"127.0.0.1", "1",
	})
	if err != nil {
		t.Fatalf("AppNetcatConfigByArgs: %v", err)
	}
	if config.runApp == nil || config.runApp.Name != ":fake" {
		t.Fatalf("runApp = %+v, want registry seat :fake", config.runApp)
	}
	cfg, ok := config.runAppConfig.(*fakeAppConfig)
	if !ok {
		t.Fatalf("runAppConfig = %T, want *fakeAppConfig", config.runAppConfig)
	}
	if strings.Join(cfg.args, " ") != "hello world" {
		t.Fatalf("fake app args = %v, want [hello world]", cfg.args)
	}
}

// TestBuiltinRegistryFakeAppDispatch 分发链路：
// spawnBuiltinApp 替所选应用建立替身输入输出并启动 Spawn。
func TestBuiltinRegistryFakeAppDispatch(t *testing.T) {
	appConn, peerConn := net.Pipe()
	defer appConn.Close()
	defer peerConn.Close()
	nconn := &secure.NegotiatedConn{
		Config:     secure.NewNegotiationConfig(),
		ConnLayers: []net.Conn{appConn},
		TopLayer:   appConn,
	}
	config := &AppNetcatConfig{
		Logger:       log.New(io.Discard, "", 0),
		LogWriter:    io.Discard,
		ctx:          context.Background(),
		runApp:       lookupBuiltinApp(":fake"),
		runAppConfig: &fakeAppConfig{args: []string{"dispatch"}},
	}

	pipeConn, err := spawnBuiltinApp(config, nconn, termout.NewProgressStats(), termout.NewProgressStats())
	if err != nil {
		t.Fatalf("spawnBuiltinApp: %v", err)
	}
	defer pipeConn.Close()

	var record fakeAppSpawnRecord
	select {
	case record = <-fakeAppSpawns:
	case <-time.After(5 * time.Second):
		t.Fatal("Spawn was not invoked through the registry")
	}
	if record.pipeConn != pipeConn {
		t.Fatal("Spawn received a different pipeConn than the dispatcher returned")
	}
	if strings.Join(record.config.args, " ") != "dispatch" {
		t.Fatalf("Spawn config args = %v, want [dispatch]", record.config.args)
	}

	// 替身输入输出已接到协商连接：调度侧写 Out，应用侧从 pipeConn 读到。
	go pipeConn.Out.Write([]byte("ping"))
	pipeConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8)
	if _, err := io.ReadFull(pipeConn, buf[:4]); err != nil {
		t.Fatalf("read via app side of pipeConn: %v", err)
	}
	if string(buf[:4]) != "ping" {
		t.Fatalf("pipe payload = %q, want ping", string(buf[:4]))
	}
}

// TestBuiltinRegistryHelpFromRegistry 帮助链路：
// -exec 旗标说明与未知应用错误都遍历注册表，假应用随之出现。
func TestBuiltinRegistryHelpFromRegistry(t *testing.T) {
	var help bytes.Buffer
	_, err := AppNetcatConfigByArgs(&help, "gonc", []string{"-h"})
	if err == nil {
		t.Fatal("-h should return flag.ErrHelp")
	}
	for _, want := range []string{":mux", ":s5s", ":s5c", ":fake"} {
		if !strings.Contains(help.String(), want) {
			t.Fatalf("-exec flag help missing registry entry %q; help:\n%s", want, help.String())
		}
	}

	_, err = AppNetcatConfigByArgs(io.Discard, "gonc", []string{
		"-e", ":nope", "-x", "socks5://127.0.0.1:1080", "127.0.0.1", "1",
	})
	if err == nil {
		t.Fatal("unknown builtin app was accepted")
	}
	if !strings.Contains(err.Error(), ":fake") || !strings.Contains(err.Error(), ":mux") {
		t.Fatalf("unknown-app error should list registry entries, got: %v", err)
	}
}

// TestBuiltinRegistryConfigureFailurePrintsUsage 预初始化失败时，
// 错误经注册表席位包裹、帮助输出经席位的 Usage 打印，且席位不被选中。
func TestBuiltinRegistryConfigureFailurePrintsUsage(t *testing.T) {
	var out bytes.Buffer
	config := &AppNetcatConfig{LogWriter: &out, Logger: log.New(&out, "", 0)}
	err := selectBuiltinApp(config, ":fake", []string{"boom"})
	if err == nil {
		t.Fatal("Configure failure should propagate")
	}
	if !strings.Contains(err.Error(), "error init :fake config") || !strings.Contains(err.Error(), "fake configure failure") {
		t.Fatalf("error = %v, want wrapped configure failure", err)
	}
	if !strings.Contains(out.String(), ":fake usage for test") {
		t.Fatalf("Usage seat not printed on failure, got: %s", out.String())
	}
	if config.runApp != nil {
		t.Fatal("failed Configure must not select the app seat")
	}
}
