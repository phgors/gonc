# 06 — 骨架：v3、cmd/gonc 与 internal/ 墙

**What to build:** 模块路径升 `/v3`；唯一 main 入口移入 `cmd/gonc`；实现包（网络扩展、安全协商、ACL、杂项、easyp2p 及 apps 分解产物）收进 `internal/` 墙内。`go install …/v3/cmd/gonc@latest` 一步安装；发布流水线与本地构建脚本同步修正（含清除构建脚本里 `go mod init` 的坏味道）。仓内 import 一次性改写，构建即刻回绿。

**Blocked by:** 04 — 裁剪：KCP 桥、端口轮换与桥接回调摘除；05 — 裁剪：HTTP 文件共享与嵌入层

**Status:** done

- [x] module 路径 v3，main 入口在 cmd/gonc，实现包在 internal/ 下
- [x] 仓内 import 全部改写，`go build` / `go test ./...` 绿
- [x] release 工作流与构建脚本指向新路径，坏味道清除
- [x] `go install` 新路径安装并冒烟运行成功（人工验证一次）
  - 本地 `go install ./cmd/gonc` 安装并运行 `-h` 冒烟通过；远程 `@latest` 待推送打标后由维护者复验
