# 06 · 链路握手参数编解码：写拼读嗅

Status: done
Blocked by: 05

## 问题（报告候选 5 + 候选 6 残屑）

同一握手词汇写侧手工 sendConf += 拼接、读侧 strings.Contains 子串嗅探（peer_active=1）；parseLinkConfig 合成 _user/_password/_tls 暗道参数、setupLinkRuntimeConfig 读回。

## 方案

appendLinkParam 写侧单源（首参 ?/后续 & 规则一处）；读侧 peer_active 归 query 习语；parseLinkConfig 返回 linkConfig 结构体（User/Pass/UseTLS 显式字段），setupLinkRuntimeConfig 改收结构体、查询集只承载真线上参数。

## 验收

- [x] appendLinkParam 落地，写侧三参数追加（peer_active/peer_pp/owner）单源
- [x] peer_active 子串嗅探消灭（parse 先行 + rParams.Get）
- [x] _user/_password/_tls 暗道参数消亡（linkConfig{User,Pass,UseTLS} 显式字段，cert/key/pp 等真线上参数留查询集）
- [x] 四条隧道特征化 + 反向隧道/抢占两用例不断言改全绿
- [x] go build / go test 全绿

## Comments

- 2026-08-25 setupLinkRuntimeConfig 签名 (scheme, params url.Values) → (lc *linkConfig)：TLS 分支读 lc.UseTLS（原 _tls=="1"）、s5 分支读 lc.User/Pass（原 _user/_password）；L 侧调用点随 lc 化（lScheme/lHost/lParams 局部变量消亡）。
- 2026-08-25 mux_link_scheme_test 经公共面测试不受签名变化影响（grep 零直接引用）。
