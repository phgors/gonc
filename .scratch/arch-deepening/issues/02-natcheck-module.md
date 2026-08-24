# 02 · NAT 检测独立成模

Status: done
Blocked by: 01

## 问题

- runNATChecker（nc.go:619-689，71 行）寄居 nc.go 管线，经 featureModulesRun 触达；NAT 检测在 CONTEXT.md 是独立领域概念 + 独立子命令。
- `STUNResult.Index` 用 `ncconfig.stunServers` 回表，而探测消费 ctx 里 `settings.STUNServers`——靠 nc.go:227→236 同源赋值保持对齐的隐式约定。
- 地址汇总打印复制 easyp2p 未导出的 addressesPrint（nc.go:667 ≈ p2p.go:686）。

## 方案（已裁定）

- `easyp2p.STUNResult` 增加 Server 字段，探测产出处自带标识；Index 回表删除。
- apps 侧 NAT 检测独立成模（同包文件），探测 → 报告结构体 → 打印归报告侧；复制版打印删除。
- nc.go 不再寄居 nat-check 代码。

## 验收

- [x] STUNResult.Server 落地，回表与同源约定消失
- [x] 报告结构体表驱动可裸测（renderNatCheckReport 逐行钉死旧输出）
- [x] addressesPrint 复制版删除（apps 侧呈现归 natcheck.go 渲染器）
- [x] `gonc nat-check` 帮助输出不变（help_groups_test 红线绿）
- [x] go build / go test 全绿（317 passed）
