# gonc

P2P sessions with automatic NAT traversal and SOCKS5 networking: peers authenticate with a shared session key, connect directly (via relay fallback when needed), and carry a tunneled SOCKS5 proxy on top.

## Agent skills

### Issue tracker

Issues are tracked as local markdown files under `.scratch/<feature-slug>/`. See `docs/agents/issue-tracker.md`.

### Triage labels

The five canonical triage roles are used as-is (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## 注释纪律（防腐条款）

- 改代码必须同步更新其注释；注释与代码行为冲突视为 bug。
- 注释全中文（标识符与协议术语保留英文原词）；每个导出的 type/func/method 必须有 `// IdentName 说明…` 风格 godoc。
- 复杂流程函数用三行头（上游/下游/不变量）锚定调用链，只用符号名锚定、不用行号。
- 风格规范全文见 `.scratch/code-commentary/spec.md`；架构地图见 `docs/architecture.md`。
