package gonc_test

// pkg 层依赖方向不变式（ADR-0006）的守护测试。
// 上游是 go list 导出的包元数据（含 -test 测试依赖闭包）；下游是
// `go test ./...` 与 CI；不变量：pkg 任何包（含 _test.go）不得 import
// gonc/v4/internal/*，pkg 间只允许白名单方向，netx/acl 不依赖本仓任何包。

import (
	"os/exec"
	"strings"
	"testing"
)

const modulePath = "github.com/threatexpert/gonc/v4"

// allowedPkgEdges 是 pkg 内部跨包依赖白名单：包 → 允许引用的本仓 pkg 集合
// （socks5→secure 源于链式上游的 TLS/KCP 协商与 UDP 中继加密）。
var allowedPkgEdges = map[string]map[string]bool{
	modulePath + "/pkg/easyp2p": {
		modulePath + "/pkg/netx":   true,
		modulePath + "/pkg/secure": true,
	},
	modulePath + "/pkg/secure": {
		modulePath + "/pkg/netx": true,
	},
	modulePath + "/pkg/netx": {},
	modulePath + "/pkg/acl":  {},
	modulePath + "/pkg/mux": {
		modulePath + "/pkg/netx": true,
	},
	modulePath + "/pkg/socks5": {
		modulePath + "/pkg/acl":    true,
		modulePath + "/pkg/netx":   true,
		modulePath + "/pkg/secure": true,
	},
}

// goncFreePkgs 是不允许引用本仓任何包的 pkg（netx/acl 语义上仅标准库，
// golang.org/x/* 视为准标准库放行）。
var goncFreePkgs = map[string]bool{
	modulePath + "/pkg/netx": true,
	modulePath + "/pkg/acl":  true,
}

// TestPkgClosureExcludesInternal 验证 pkg 全部包的依赖闭包（含测试二进制）
// 不出现任何 internal 包。
func TestPkgClosureExcludesInternal(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-test", "./pkg/...").Output()
	if err != nil {
		t.Fatalf("go list -deps -test ./pkg/... 失败: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if strings.HasPrefix(dep, modulePath+"/internal/") {
			t.Errorf("pkg 依赖闭包含 internal 包（违反 ADR-0006）: %s", dep)
		}
	}
}

// TestPkgDirectEdgesFollowAllowlist 验证 pkg 间直接 import（含各包测试
// 代码的 TestImports/XTestImports）只落在白名单内。
func TestPkgDirectEdgesFollowAllowlist(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.ImportPath}}\t{{join .Imports \" \"}}\t{{join .TestImports \" \"}}\t{{join .XTestImports \" \"}}", "./pkg/...").Output()
	if err != nil {
		t.Fatalf("go list ./pkg/... 失败: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Split(line, "\t")
		// go list 可能省略空尾字段，补齐到固定四段
		for len(fields) < 4 {
			fields = append(fields, "")
		}
		pkg := fields[0]
		imports := append(append(strings.Fields(fields[1]), strings.Fields(fields[2])...), strings.Fields(fields[3])...)
		allowed, listed := allowedPkgEdges[pkg]
		if !listed {
			t.Errorf("pkg 包 %s 未登记依赖白名单（请同步更新 deps_invariants_test.go）", pkg)
			continue
		}
		for _, imp := range imports {
			if !strings.HasPrefix(imp, modulePath+"/pkg/") {
				continue
			}
			if goncFreePkgs[pkg] {
				t.Errorf("%s 不允许引用本仓任何包，发现 %s", pkg, imp)
			}
			if !allowed[imp] {
				t.Errorf("%s 引用 %s 不在白名单内", pkg, imp)
			}
		}
		if goncFreePkgs[pkg] {
			// 第三方限制只约束包本体（测试依赖允许引入错误注入等辅助库）
			for _, imp := range strings.Fields(fields[1]) {
				if strings.HasPrefix(imp, "github.com/") || strings.HasPrefix(imp, "gopkg.in/") {
					t.Errorf("%s 仅允许标准库与 golang.org/x/*，发现第三方 %s", pkg, imp)
				}
			}
		}
	}
}
