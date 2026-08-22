package apps

// 内置应用注册表：一张表同时驱动连接分发、预初始化与帮助输出。
// 新增内置应用 = 一个专属文件（配置解析 + 运行实现 + init 里的一行注册），
// 全链路即刻生效，调度代码无需改动。

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/threatexpert/gonc/v3/internal/netx"
	"github.com/threatexpert/gonc/v3/internal/secure"
	"github.com/threatexpert/gonc/v3/internal/termout"
)

// BuiltinApp 是注册表的一席。
type BuiltinApp struct {
	// Name 以 ":" 开头的应用名，如 ":mux"。
	Name string

	// Configure 预初始化：把子参数解析为应用配置，挂到会话配置的
	// runAppConfig 上（日志经 ncconfig.LogWriter）。参数仅在 -e 用户
	// 输入边界切分一次。
	Configure func(ncconfig *AppNetcatConfig, args []string) error

	// Spawn 在协商连接上启动应用：pipeConn 是应用的替身输入输出。
	// 由调度统一以 goroutine 启动。
	Spawn func(ncconfig *AppNetcatConfig, nconn *secure.NegotiatedConn, pipeConn *netx.PipeConn, statsIn, statsOut *termout.ProgressStats)

	// Usage 把本应用的用法打印到 w，帮助输出统一由注册表驱动；
	// 未提供则跳过该应用的帮助行。
	Usage func(w io.Writer)
}

var builtinApps []*BuiltinApp

// registerBuiltinApp 挂入一席内置应用；由各应用文件在 init 中调用。
func registerBuiltinApp(app *BuiltinApp) {
	builtinApps = append(builtinApps, app)
}

func lookupBuiltinApp(name string) *BuiltinApp {
	for _, app := range builtinApps {
		if app.Name == name {
			return app
		}
	}
	return nil
}

// builtinAppNames 遍历注册表产出应用名列表，驱动旗标说明与错误提示。
func builtinAppNames() []string {
	names := make([]string, 0, len(builtinApps))
	for _, app := range builtinApps {
		names = append(names, app.Name)
	}
	return names
}

// builtinAppFlagUsage 产出 -exec 旗标的说明文本（注册表驱动）。
func builtinAppFlagUsage() string {
	return fmt.Sprintf("runs a built-in app (%s) for each connection", strings.Join(builtinAppNames(), ", "))
}

// selectBuiltinApp 选中注册表席位并完成预初始化。
// name 是应用名（":mux" 等），args 为已切分的子参数；
// 非注册表内的 ":xxx" 报未知内置命令并列出可用应用，
// 不带 ":" 前缀的按已裁剪的外部命令执行拒绝。
func selectBuiltinApp(ncconfig *AppNetcatConfig, name string, args []string) error {
	app := lookupBuiltinApp(name)
	if app == nil {
		if strings.HasPrefix(name, ":") {
			return fmt.Errorf("unknown built-in command: %s (available: %s)", name, strings.Join(builtinAppNames(), ", "))
		}
		return fmt.Errorf("external command execution (-e %q) is removed; only built-in \":app\" commands are supported", name)
	}

	if err := app.Configure(ncconfig, args); err != nil {
		if err != flag.ErrHelp {
			if app.Usage != nil {
				app.Usage(ncconfig.LogWriter)
			}
			return fmt.Errorf("error init %s config: %v", name, err)
		}
		return err
	}

	ncconfig.runApp = app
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
