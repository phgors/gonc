# 06 — apps 数据面注释（socks5u / nc / mux / proxyserver / proxyclient / s5s / pp_listener）

**What to build:** SOCKS5 与隧道数据面大件：socks5u.go（2826 行，存量英文注释同批翻译归一，可拆两个提交）、nc.go、mux.go（GlobalPortRegistry 跨会话端口仲裁按 L3）、proxyserver.go、proxyclient.go、s5s.go、pp_listener.go。SOCKS5 协议头与 UDP 封包字节布局处可用 L4 逐行。

**Blocked by:** 无（按序实施）

**Status:** ready-for-agent

- [ ] socks5u.go 翻译归一 + 补全（可拆两提交）
- [ ] nc / mux / proxy* / s5s / pp_listener 补全，端口仲裁 L3
- [ ] go build ./... + go test ./... 全绿

## Comments
