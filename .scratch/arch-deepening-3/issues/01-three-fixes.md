# 01 · 三小修：闭包竞争 / 界外索引 / STUN 误诊

Status: done

## 问题（三处真 bug，报告候选 7）

- p2p.go decoder 闭包 `if err = ...` 写外层命名返回 err——broker 回调协程并发投递即写写竞争。
- p2p.go:502 裸索引 settings.MQTTBrokerServers[srvIndex]——票 04 给两处孪生加护栏时漏网。
- p2p.go:454 丢弃 DetectNATAddressInfoContext 错误——本地 STUN 全败冒充「与对端无共同网络」。

## 方案

①`err :=` 局部遮蔽；②brokerDisplayName 助手三处收编；③空本地清单分支并入原错误。

## 验收

- [x] decoder 闭包两处写外层 err 全部局部遮蔽（race 结构消灭，注释记因）
- [x] brokerDisplayName 护栏助手落地，三处日志位点统一（越界/解析失败回 "?"）
- [x] detectErr 保留并在空本地清单分支优先归因（对端清单空的旧语义不变）
- [x] go build / go test 全绿

## Comments

- 2026-08-25 ③的行为边界：仅当本地清单空且探测有错时改报 local NAT detection failed；本地非空（部分成功）或对端清单空维持旧消息——诊断修正不扩及既有语义。
