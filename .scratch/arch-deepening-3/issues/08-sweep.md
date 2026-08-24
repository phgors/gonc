# 08 · 清扫收尾

Status: done
Blocked by: 07

## 方案（报告清扫单）

①parseAckCaps 表测 + pp=v2 能力失配 scripted 用例 ②进度启停舞步 ×4 收口 ③:s5s 测试 harness 合一（onSessionDone 钩子）④socks5client:328 空 then 反转（票 05 随行已偿）⑤nc.go 两条 Progressf 巨格式串段拼。记因不动：p2p.go 拆分（chore 随触及）、secure Default* 导出、ROLE_DEBUG。

## 验收

- [x] ①：parseAckCaps 六格表测（老版本无段/空值/多段/空项）+ L 配 pp=v2 而 scripted 假 agent 回无 caps ACK 的失配分支（「升级对端」语义）——两处零覆盖面清偿
- [x] ②：startSessionProgress 助手（start-returns-stop 形态对齐 startP2PProgress），TCP/UDP keepOpen 两处 + 单连接形态三处舞步收口
- [x] ③：startS5SListenerNotify（onSessionDone 钩子），startLoopbackS5S 退役为薄包——harness 单源
- [x] ④：票 05 随行偿清（keyingMaterial 判断反转）
- [x] ⑤：连接数段一处拼（" | " / " | %d | "），格式串单源、无连接不渲染语义保持
- [x] go build / go test 全绿（416 测试）

## Comments

- 2026-08-25 ②的 stop 语义差异如实处理：keepOpen 两处以 defer 在管线返回时停（进度与会话同生命周期）；单连接形态原即 defer——三处统一为 defer 形态，startP2PProgress 显式调用形态保持不变（P2P 编排的停点在会话函数尾）。
