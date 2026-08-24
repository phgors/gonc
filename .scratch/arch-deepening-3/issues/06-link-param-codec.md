# 06 · 链路握手参数编解码：写拼读嗅

Status: todo
Blocked by: 05

## 问题（报告候选 5）

同一握手词汇写侧手工 sendConf += 拼接、读侧 strings.Contains 子串嗅探（peer_active=1）——分隔规则与魔法串两边各半；parseLinkConfig 合成 _user/_password/_tls 暗道参数。

## 方案

appendLinkParam 写侧单源；读侧全量走 rParams.Get；暗道参数显式化（或消灭）。随行候选 6 残屑（Gap 6 crumb）。

## 验收

- [ ] peer_active 嗅探消灭，读写同一习语
- [ ] 暗道参数显式化
- [ ] 隧道特征化不断言改全绿
