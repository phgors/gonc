# 05 · Socks5Client.DialTimeout：深度无结构

Status: done
Blocked by: 04

## 问题（报告候选 3）

162 行内联协商准备 + CONNECT/UDP 双臂 + 收割协程；前奏被 RemoteListen 抄了 ~30 行。

## 方案

dialNegotiatedServer(timeout) 提取（DialTimeout/RemoteListen 两真消费者）；UDP ASSOCIATE 臂独立成 dialUDPAssociate 方法（L3 三行头锚定上游/下游/不变量）；公共 interface（DialTimeout/Listen/RemoteListen）不变。

## 验收

- [x] 前奏单源：dialNegotiatedServer 承载配置构建/拨号/按需协商/密钥材料回传（UDP 形态 ErrorOnFailKeyingMaterial 语义随迁）
- [x] dialUDPAssociate 独立成方法；DialTimeout 骨架化为「解析→前奏→双臂分派」
- [x] s5c/s5s/mux 隧道特征化不断言改全绿（行为保持）
- [x] 顺带修 :328 空 then 分支（清扫单 ④-i 提前偿：keyingMaterial 非零判断反转）
- [x] go build / go test 全绿

## Comments

- 2026-08-25 错误文本统一：RemoteListen 前奏的 DoNegotiation 错误旧无服务器地址、DialTimeout 有——统一为带地址形态（无测试断言，日志级变化）。
- 2026-08-25 dialUDPAssociate 内重析 address（host/port）保留原语义（UDP 臂历史上独立解析）；失败路径新增关闭控制连接（原 UDP 臂解析失败不关——移入方法后按不变量补齐，泄漏修复级）。
