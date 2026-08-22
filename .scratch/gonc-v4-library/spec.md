# gonc v4 库化改造

把 gonc 从"CLI 工具"升级为"可被外部 module 引用的 P2P/代理基础类库"，服务 xmlinker
（`E:\project\xmlinker\dev\go\xmlinker`，需求 `docs/REQUIREMENTS.md` v1.2.2）的 P2P
建连与代理数据面。调研主文档：`docs/v4-library.md`；决策记录：`docs/adr/0006-v4-library-layout.md`。

## 范围

- 只做 gonc 侧库化；xmlinker 侧接入/替换其自研包不在本册。
- xmlinker 自有信令服务器与中继服务端不纳入；信令以 `SignalingSession` 接缝 +
  MQTT 参考实现随包迁出。
- 覆盖四层：打洞/NAT（easyp2p）、加密协商（secure）、多路复用（mux 原语）、
  隧道 SOCKS5（socks5 原语 + acl）。

## 已定决策（grill 访谈定案，详见 ADR-0006）

1. module 升 `/v4`，破坏性一步到位。
2. 分层迁出：`easyp2p/secure/netx/acl` → `pkg/`；apps 拆出 `pkg/mux` 与
   `pkg/socks5` 原语；`cli/termout/apps 编排` 留 internal。
3. 隧道层只导出原语；L;R 握手/端口仲裁/DNS 旁路等编排留 internal/apps 作参考实现。
4. 协议差异补为可配置能力（不动 CLI 默认）：KCP-底/TLS-上叠加、RSA2048 口令派生、
   TLS 套件白名单；yamux 已可选引擎，仅默认值差异。
5. MQTT 信令实现随 easyp2p 迁出变公共（作为接缝参考实现）。

## 工单序列

| # | 工单 | 依赖 |
|---|---|---|
| 01 | module 升 /v4 + 四包迁 pkg/ | — |
| 02 | 拆 pkg/mux 会话原语 | 01 |
| 03 | 拆 pkg/socks5 原语族 | 01 |
| 04 | secure 三协议能力 | 01 |
| 05 | 公共 API 审视 + godoc + 接入示例 | 02,03,04 |
| 06 | 文档收尾（architecture/mkdocs/ADR） | 05 |
