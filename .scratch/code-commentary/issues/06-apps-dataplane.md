# 06 — apps 数据面注释（socks5u / nc / mux / proxyserver / proxyclient / s5s / pp_listener）

**What to build:** SOCKS5 与隧道数据面大件：socks5u.go（2826 行，存量英文注释同批翻译归一，可拆两个提交）、nc.go、mux.go（GlobalPortRegistry 跨会话端口仲裁按 L3）、proxyserver.go、proxyclient.go、s5s.go、pp_listener.go。SOCKS5 协议头与 UDP 封包字节布局处可用 L4 逐行。

**Blocked by:** 无（按序实施）

**Status:** done

- [x] socks5u.go 翻译归一 + 补全（单提交完成，未拆分）
- [x] nc / mux / proxy* / s5s / pp_listener 补全，端口仲裁 L3
- [x] go build ./... + go test ./... 全绿

## Comments

单提交完成（socks5u 实际缺口小于预估，未达拆分阈值）。nc.go：AppNetcatConfig（每会话配置的去全局化容器）补类型与关键字段注释，约 25 个函数补 godoc，handleNegotiatedConnection（协商连接交付点）加 L3 三线头。mux.go：AppMuxConfig/PortOwner/MuxSessionConfig 等类型补全，runLinkSessionWithHandshake/handleLinkAgentMode 握手与端口抢占（GlobalPortRegistry 裁决规则）扩写 godoc。socks5u.go：Socks5uConfig/Socks5Request/Socks5BindConn/socks5listener 补类型注释，ServeProxyOnTunnel 的块注释转 godoc，隧道形态三 handler 与 BIND 监听族补 godoc，英文存量（RSV/FRAG、BND.ADDR 解析、listener 方法）翻译归一。proxyclient.go 的 Dialer 接口/ProxyClientConfig/URL 与链式解析族、proxyserver.go 四个协议入口、s5s.go 配置结构体、pp_listener 两处小缺口补齐。
