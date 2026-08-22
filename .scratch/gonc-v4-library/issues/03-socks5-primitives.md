# 03 — 拆出 pkg/socks5 原语族

**What to build:** 把 `internal/apps` 中 SOCKS5 相关**原语**拆出为公共包 `pkg/socks5`，编排留在 apps：迁出 `socks5u.go` 的帧编解码（握手/请求解析 CONNECT·BIND·UDP ASSOCIATE/响应，ATYP IPv4+IPv6）、三命令 handler 核心逻辑（直连与隧道两种挂法）、UDP 中继帧封装、`ServeProxyOnTunnel` 的 SOCKS5/HTTP 首字节分流；`pp_listener.go` 的 PROXY protocol v1/v2 剥离；`proxyclient.go` 的链式上游（`ProxyClient`/`HttpConnectClient`/`Socks5Client`/`CreateSocks5UDPClient`）。留在 internal/apps：L;R 握手、`GlobalPortRegistry`、`globalBindManager`、DNS UDP→TCP 旁路、`:mux`/`:s5s` 注册表与组装、`proxyserver.go` 的独立服务端组装（可后续再议）。拆分以"apps 编译期零行为变化"为准，handler 逻辑通过参数注入依赖（dialer/ACL/日志）而非引用 apps 配置。

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] pkg/socks5：编解码 + 三 handler 原语 + UDP 中继帧 + SOCKS5/HTTP 分流 + pp 剥离
- [ ] 链式上游 client 族迁入（proxyclient）
- [ ] internal/apps 改调 pkg/socks5，socks5 全部既有测试迁移/回归全绿
- [ ] handler 原语不出现对 AppNetcatConfig/包级全局的依赖（编译期验证）
