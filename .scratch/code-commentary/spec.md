# Spec · 代码注释工程（code-commentary）

Status: in-progress
Created: 2026-08-23

## Problem Statement

v3 重构后实现包收进 internal/，但注释覆盖严重不均：热点文件（easyp2p/p2p.go 导出 45 个仅 9 个有 godoc、secure/negotiation.go 15/4、netx/UDPSession.go 22/5）几乎裸奔，apps/socks5u.go 等中英混杂，跨包调用链（cli → apps 编排 → easyp2p/netx/secure）没有一处地图可循。重构解决了"代码结构"问题，"理解层"的阅读费劲依然存在。

## Solution

为 internal/ 核心包补全中文注释并新增架构地图页，让半年后的维护者与后续 agent 能顺着注释跟踪代码。分 7 批交付，每批一个 commit、构建测试全绿。读者定位：回归读者 + 后续改代码的 agent；注释必须能被代码行为证实，宁缺毋滥。

## 风格规则（共识，全批适用）

- 全中文（含 godoc），标识符与协议术语保留英文原词；存量英文注释同批翻译归一
- 硬线：每个导出 type/func/method 必须有 `// IdentName 说明…` 风格 godoc；未导出按复杂度取舍
- 深度四层：L1 包级导读 / L2 godoc / L3 复杂函数分段注释 / L4 逐行仅限密码学与协议字节解析高密度处
- L3 用固定三行头（上游/下游/不变量），只用符号名锚定、不用行号
- 代码体现 ADR 决策处标注 ADR 编号
- 已注释良好文件（lan.go、acl.go）只补缺口不重写；测试只注场景意图；trivial 不注

## 批次（每批独立 commit，`go build ./...` + `go test ./...` 绿才提交）

1. internal/cli（并入工作区已开工的 p2pOptions 字段注释）
2. apps 编排层：p2p_orchestration / constructors / registry / signal / strx
3. internal/easyp2p（lan.go 只补缺口）
4. internal/secure
5. internal/netx
6. apps 数据面：socks5u（可拆两提交）/ nc / mux / proxyserver / proxyclient / s5s / pp_listener
7. acl、lan、termout 补缺 + 新建 docs/architecture.md（包职责地图、分层依赖图、P2P 建连控制面时序、SOCKS5 隧道数据面，进 mkdocs 导航）+ AGENTS.md 中文防腐条款

## 验收

- 每批自验：构建+测试绿，注释行为描述对照特征化测试与 ADR 交叉校验
- 第 1 批由用户过目定基调，后续批摘要放行

## Out of Scope

- CONTEXT.md（根目录 agent 词汇表）不改写
- cmd/gonc（11 行薄壳）与测试断言本身
- 注释之外的任何行为变更
