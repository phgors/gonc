# 07 · NegotiationConfig 字段契约 + 短钥守卫

Status: todo
Blocked by: 06

## 问题（报告候选 6）

KeepAlive godoc「TCP keepalive 秒数」失实（:325-328 兼作 UDP 心跳间隔）；ReadIdleTimeoutSecond 兼作 KCP 握手超时未记；Key/KeyType 双义（PSK 口令 vs ECDHE 32 字节裸串）无契约；ss/dss ECDHE copy 无长度校验——短钥静默零填充（KCP 路径 :587 有校验）。

## 方案

三字段双义如实入 godoc（消费点锚定）；ss/dss 短钥报错守卫对齐 KCP 路径。字段拆分不做（调用方一值两用，deletion test 不过）。

## 验收

- [ ] 失实 godoc 修正；双义契约入册
- [ ] 短钥立即报错（表测钉死）
- [ ] go build / go test 全绿
