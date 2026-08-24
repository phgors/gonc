# 05 · Socks5Client.DialTimeout：深度无结构

Status: todo
Blocked by: 04

## 问题（报告候选 3）

162 行内联协商准备 + CONNECT/UDP 双臂 + 收割协程；前奏被 RemoteListen 抄了 ~30 行（第二消费者坐实提取）。

## 方案

dialNegotiatedServer(timeout) 提取（两调用方）；UDP ASSOCIATE 臂独立成方法；公共 interface（DialTimeout/Listen/RemoteListen）不变。

## 验收

- [ ] 前奏单源，UDP 臂成方法，DialTimeout 骨架化
- [ ] e2e 特征化不断言改全绿
- [ ] go build / go test 全绿
