package apps

// 注册表守护测试：注册一个假内置应用——一个文件 + 一行注册，
// 连接分发经同一注册表生效，证明新增内置应用的扩展成本恒定。
// （-e 载荷入口退役后，预初始化归构造器所有，注册表只承载连接分发。）

import (
	"context"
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
	// 一行注册：此处不改动任何分发代码。
	registerBuiltinApp(&BuiltinApp{
		Name: ":fake",
		Spawn: func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats) {
			fakeAppSpawns <- fakeAppSpawnRecord{
				config:   ncconfig.runAppConfig.(*fakeAppConfig),
				pipeConn: pipeConn,
			}
		},
	})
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

// TestBuiltinRegistryUnknownSeat 未注册的应用名查无席位。
func TestBuiltinRegistryUnknownSeat(t *testing.T) {
	if lookupBuiltinApp(":nope") != nil {
		t.Fatal("unknown builtin name should not resolve to a seat")
	}
	if lookupBuiltinApp(":fake") == nil {
		t.Fatal("registered builtin name should resolve")
	}
}

// TestSpawnWithoutSelectedApp 未选席位或未初始化配置时 Spawn 拒绝启动。
func TestSpawnWithoutSelectedApp(t *testing.T) {
	config := &AppNetcatConfig{Logger: log.New(io.Discard, "", 0), LogWriter: io.Discard}
	if _, err := spawnBuiltinApp(config, nil, nil, nil); err == nil {
		t.Fatal("spawn without runApp should fail")
	}
	config.runApp = lookupBuiltinApp(":fake")
	if _, err := spawnBuiltinApp(config, nil, nil, nil); err == nil {
		t.Fatal("spawn without runAppConfig should fail")
	}
}
