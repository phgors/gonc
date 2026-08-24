# 08 · runP2PSession KeepOpen 循环级回环测试

Status: done
Blocked by: 07

## 问题

- 票 04 打通了 dialP2P 全链进程内驱动，但 KeepOpen 常驻循环（runP2PSession：dial → 交付 → 2s → 重入）与 10s 失败重试路径仍无覆盖——工厂形态（NewSignal 每次尝试供给一个会话）的重试安全主张只被论证、未被钉死。
- gofmt 全库存量偏差（票 03/06 记因未动）一并清偿。

## 方案（已裁定）

- TestRunP2PSessionKeepOpenLoop：等待端以 KeepOpen+WaitRendezvous 跑真 runP2PSession，发起端两次独立拨号；断言双会话建连互传、会合段完整重演、工厂按尝试消耗 ≥2、ctx 取消后循环返回 0。
- gofmt -w 全库（chore 提交，纯机械）。

## 验收

- [x] 第一条会话：会合→穿透→ss 协商→双向互传，等待端交付回调收到消息并回显
- [x] 发起端断开后循环 2s 重入会合，第二条会话完整重演（SYN@/ACK@/salt 第二轮）
- [x] 信令源工厂消耗计数 ≥2（按尝试供给的 KeepOpen 重试安全钉死）
- [x] ctx 取消常驻循环返回 0
- [x] gofmt -l 全库清零（chore 提交 8b5c58c）
- [x] go build / go test 全绿（393 测试）

## Comments

- 2026-08-25 时序记录：发起端第二条拨号须等等待端 2 秒重入会合之后再发起（sleep 3s）——早到的 SYN 在等待端尚未重订阅时按 QoS 语义丢弃，属信令本性而非缺陷。
- 2026-08-25 交付回调形态：等待端 HandleConnection 注入「读一条→回显→上报」，console 传 nil（回调自带不消费宿主 IO 的测试形态）。
