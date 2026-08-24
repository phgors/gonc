# 05 · termout 进度协议一处拥有

Status: done
Blocked by: 04

## 问题

- 「什么算一行进度」是 apps 与 termout 之间按字节形状维系的隐式契约：isProgressWrite 嗅探「以 \r 结尾且无 \n」，拼 `"...%02d:%02d:%02d\r"` 的一端在 apps/nc.go——两边各写一半、无任何一方写下契约。
- apps/constructors.go 两处 type-assert `*termout.SwitchableWriter`（复用不重包 + Enable(verbose)），具体类型成为 AppNetcatConfig 的隐式 interface。
- termout 整包零测试。

## 方案（已裁定）

- termout 出 `Progressf(format, …)`：`\r` 约定、节流、擦除补空全部唯一归属 termout。
- apps 定义自己的窄 interface 消费（消费方持有 interface），nc.go 不再手拼 `\r`。
- 两处 type-assert 收编为 termout 助手（ReuseOrNew + SetEnabled）。
- 补 termout 首个测试。

## 验收

- [x] nc.go 渲染器无 `\r` 手拼（两处 Fprintf…\r 换 Progressf），终态 \n 行仍走 LogWriter（同底层互斥保序）
- [x] constructors.go 零裸 type-assert（ReuseOrNew / SetEnabled 收编，具体类型知识归 termout）
- [x] apps 代码面对 termout.SwitchableWriter 零引用（grep 仅余注释）
- [x] progressDisplayView 增 Progress 窄 interface 面（progressLineWriter，消费方持有）；底层非 SwitchableWriter（如测试 io.Discard）时不渲染秒级行——与丢弃语义一致
- [x] termout 首测试落地：判定四格/禁用丢弃/补空与幽灵擦除/密日志节流/Progressf \r 归属/ReuseOrNew/SetEnabled/NewLog 时间戳形态
- [x] go build / go test 全绿

## Comments

- 2026-08-25 补空断言修正实录：lastProgressLen 记的是**未填充**的可见长度——短进度补空到 6 字符显示宽后，等长（2 字符）日志不触发幽灵擦除；擦除以未填充长为准。此为现行为，测试按实钉死（填充宽 vs 记录长的残影角落为纯外观，不动）。
- 2026-08-25 asProgressFace 返回 nil 的语义选择：进度行只应落到「可覆盖」的终端写入面；io.Discard 等无名面直接不渲染，与丢弃本意一致，生产路径（构造器恒给 SwitchableWriter）不受影响。
