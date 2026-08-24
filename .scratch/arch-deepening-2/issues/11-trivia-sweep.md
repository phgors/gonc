# 11 · 鸡毛四项清偿

Status: done
Blocked by: 10

## 问题

第二轮扫描与战役过程中的鸡毛级遗留：featureModulesRun 单模块字符串注册表、init_TLS 下划线命名、假 STUN 应答器跨包双份、cli --proxy 双机制 required 检查。

## 方案（已裁定）——三做一记因

1. featureModulesRun []string+switch 退役 → `natCheckMode bool` 直派 runNATChecker（单模块的字符串注册表属假想面；unknown-module 分支随之消亡）。
2. `init_TLS` → `initTLS`（godoc 风格归一）。
3. cli `--proxy` 手检删除——MarkFlagRequired 已在 RunE 前裁决，手检是死代码（无测试断言其消息）。
4. 假 STUN 应答器跨包双份：**记因不做**——easyp2p 侧是每测试内联、各带生命周期观测通道（peerClosed 等），apps 侧是循环式可复用助手；合议需引入 one-shot/观测旋钮面，超过重复本身（deletion test：共享助手不聚知识、只添 options）。

## 验收

- [x] natCheckMode 直派，runFeatureModules 与 unknown-module 分支删除，构造器测试断言同步
- [x] initTLS 改名两处
- [x] cli 手检删除（注释指向 MarkFlagRequired 单一裁决点）
- [x] 假 STUN 双份记因（本票 Comments）
- [x] go build / go test 全绿（400 测试）
