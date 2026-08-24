# arch-deepening-3 · 架构深化战役（第三轮）

Status: done
Completed: 2026-08-25（八票全落地；416 测试全绿）
Created: 2026-08-25（第三轮扫描报告 architecture-review-20260825-031452.html，七候选全采纳；ADR 0005–0012 复核无冲突）

## 目标

第三轮扫描定位的机会按序落地：两处真 bug 修复优先、死面删除先于测试铺（免钉死死行为）、两大测试面随后、结构/接口深化殿后、清扫收尾。词汇 /codebase-design，领域语言 CONTEXT.md。

## 已锁定共识（报告七候选全做，关键裁定随报告理由）

1. **顺序**：01 三小修（真 bug 优先惯例）→ 02 死面清算（删除先于测试）→ 03 监听/拨号覆盖 → 04 线上仲裁 → 05 DialTimeout → 06 参数 codec → 07 NegotiationConfig → 08 清扫。
2. **02**：localbind 死分支直接删（不可达已证明；未来若需 dial 期本地绑定走 ProxyClientConfig.LocalAddr 既有面）；keepAlive 死返回从 seam 签名删除（一改五处机械）。
3. **03**：纯覆盖票不重塑——五场景（port0 交付/keepOpen 二连/ACL 拒绝/:s5s EnableBind 驱动 retrySocks5Bind/UDP 错误路径），harness 沿 nc_delivery_test 形态。
4. **04**：startLinkTunnelOverPipe 参数化 rConf；反向隧道（R=s5,L=none）+ 同指纹线上抢占两场景。
5. **05**：dialNegotiatedServer 提取（DialTimeout/RemoteListen 两真消费者）+ UDP ASSOCIATE 臂独立成方法；公共 interface 不变。
6. **06**：appendLinkParam 写侧单源、读侧全量走 rParams（peer_active=Get 消灭子串嗅探）、_user/_password/_tls 暗道参数显式化。
7. **07**：KeepAlive/ReadIdleTimeoutSecond 双义如实入 godoc（KeepAlive 现 godoc 失实以 bug 论）+ ss/dss ECDHE 短钥报错守卫（对齐 KCP 路径既有校验）；字段拆分不做（今日所有调用方一值两用，deletion test 不过）。
8. **08 清扫**：ack caps 表测+pp 失配 scripted、进度启停舞步 ×4 收口、s5s 测试 harness 合一（onSessionDone 钩子）、socks5client 空 then 反转、Progressf 巨格式串段拼。记因不动：p2p.go 拆分（chore 随下次触及执行器）、secure Default* 导出（反全局钉子）、ROLE_DEBUG env 读（规划器纯度已保）。
9. ADR 纪律：本轮无新 ADR（无架构级新决策；全部为修复/覆盖/内深化）。

## 依赖边

02 先于 03（删除死分支后再铺测试）；其余依序独立可提交。
