package apps

// 内置应用注册表：一张表驱动连接分发。新增内置应用 = 一个专属文件
// （配置组装 + 运行实现 + init 里的一行注册），全链路即刻生效，
// 调度代码无需改动。预初始化归结构化构造器所有（NewP2PConfig /
// NewSocks5ServerConfig 选中席位并组装应用配置）。

import (
	"fmt"

	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// BuiltinApp 是注册表的一席。
type BuiltinApp struct {
	// Name 以 ":" 开头的应用名，如 ":mux"。
	Name string

	// Spawn 在协商连接上启动应用：pipeConn 是应用的替身输入输出。
	// 由调度统一以 goroutine 启动。
	Spawn func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats)
}

// builtinApps 内置应用注册表；各应用文件 init 时经 registerBuiltinApp 挂入。
var builtinApps []*BuiltinApp

// registerBuiltinApp 挂入一席内置应用；由各应用文件在 init 中调用。
func registerBuiltinApp(app *BuiltinApp) {
	builtinApps = append(builtinApps, app)
}

// lookupBuiltinApp 按名取席位（如 ":mux"）；未注册返回 nil。
func lookupBuiltinApp(name string) *BuiltinApp {
	for _, app := range builtinApps {
		if app.Name == name {
			return app
		}
	}
	return nil
}

// spawnBuiltinApp 为所选应用建立替身输入输出并经注册表启动 Spawn。
// 返回的 PipeConn 由调用方在连接结束时 Close。
func spawnBuiltinApp(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, statsIn, statsOut *termout.ProgressStats) (*netx.PipeConn, error) {
	if ncconfig.runApp == nil {
		return nil, fmt.Errorf("no builtin app selected")
	}
	if ncconfig.runAppConfig == nil {
		return nil, fmt.Errorf("not initialized %s config", ncconfig.runApp.Name)
	}
	pipeConn := netx.NewPipeConn(nconn)
	go ncconfig.runApp.Spawn(ncconfig, nconn, pipeConn, statsIn, statsOut)
	return pipeConn, nil
}
