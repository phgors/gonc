# 07 · NegotiationConfig 字段契约 + 短钥守卫

Status: done
Blocked by: 06

## 问题（报告候选 6）

KeepAlive godoc「TCP keepalive 秒数」失实（:325-328 兼作 UDP 心跳间隔）；ReadIdleTimeoutSecond 兼作 KCP 握手超时未记；Key/KeyType 双义无契约；ss/dss ECDHE copy 无长度校验——短钥静默零填充（KCP 路径有校验）。

## 方案

三字段双义如实入 godoc（消费点锚定）；ss/dss ECDHE 短钥报错守卫。字段拆分不做（调用方一值两用，deletion test 不过）。

## 验收

- [x] KeyType 契约：ECDHE=32 字节裸钥字符串形态（跨 seam 传递路径写明）/PSK=口令派生；Key 随附
- [x] KeepAlive 双义入册（TCP keepalive 秒数 / UDP 心跳间隔，startUDPKeepAlive 消费）——失实 godoc 修正
- [x] ReadIdleTimeoutSecond 双义入册（协商读超时 / KCP 握手超时，doKCP 消费）
- [x] ss/dss ECDHE 短钥立即报错（对齐 createKCPBlockCryptFromKey 的 32 字节校验）
- [x] 守卫即日逮到三个测试短钥（nc_delivery/nc_listener 的 24/21 字符钥——历史上被静默零填充通过），修为恰 32 字节
- [x] go build / go test 全绿

## Comments

- 2026-08-25 守卫的即时战果即验收：三处测试钥在静默零填充下「碰巧」工作，属报告所言洞的真实现身——修复后语义为显式 32 字节契约。
