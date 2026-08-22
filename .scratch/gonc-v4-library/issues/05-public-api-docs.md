# 05 — 公共 API 审视与接入示例

**What to build:** 对 `pkg/*` 全部导出符号做一次审视：导出面宁小勿大（内部互用的符号降为小写、确需跨包的保留导出）；按仓库注释纪律补全 godoc（每个导出 type/func/method `// IdentName 说明…`，复杂流程三线头）；把 `docs/v4-library.md` §5 的 xmlinker 接入示例落成可编译的最小示例（建议 `examples/xmlinker-minimal/` 或 `_examples` 目录：打洞→协商(kcp-under-tls)→mux(yamux)→socks5 原语挂流，两端 loopback 跑通即验收）。此工单产出 pkg 公共 API 的最终承诺面。

**Blocked by:** 02, 03, 04

**Status:** ready-for-agent

- [ ] pkg 导出面审视清单（降级/保留逐包列出）
- [ ] godoc 全量补齐（golangci-lint 零警告）
- [ ] 接入示例可编译、两端 loopback 跑通（打洞用 LoopbackSignalHub）
