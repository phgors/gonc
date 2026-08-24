# 05 · termout 进度协议一处拥有

Status: todo
Blocked by: 04

## 问题

- 「什么算一行进度」是 apps 与 termout 之间按字节形状维系的隐式契约：isProgressWrite 嗅探「以 \r 结尾且无 \n」（termout/logger.go:50-64），拼 `"...%02d:%02d:%02d\r"` 的一端在 apps/nc.go:676-690——两边各写一半、无任何一方写下契约。
- apps/constructors.go:26-32 与 :81-83 两处 type-assert `*termout.SwitchableWriter`（复用不重包 + Enable(verbose)），具体类型成为 AppNetcatConfig 的隐式 interface。
- termout 整包零测试。

## 方案（已裁定）

- termout 出 `Progressf(format, …)`：`\r` 约定、1s/10s 节流、擦除补空全部唯一归属 termout。
- apps 定义自己的窄 interface 消费（消费方持有 interface），nc.go 不再手拼 `\r`。
- 两处 type-assert 收编为 termout 助手（复用不重包 + Enable 一站式）。
- 补 termout 首个测试：进度判定/节流/禁用时丢弃/擦除补空。

## 验收

- [ ] nc.go 无 `\r` 手拼，进度行走 Progressf
- [ ] constructors.go 无裸 type-assert
- [ ] termout 测试落地（进度判定 + 节流 + 禁用丢弃）
- [ ] 现有全库输出行为不变（特征化/手测一致）
- [ ] go build / go test 全绿
