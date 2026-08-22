# 03 — 拆出 pkg/socks5 原语族

**What to build:** 把 `internal/apps` 中 SOCKS5 相关**原语**拆出为公共包 `pkg/socks5`，编排留在 apps：迁出 `socks5u.go` 的帧编解码（握手/请求解析 CONNECT·BIND·UDP ASSOCIATE/响应，ATYP IPv4+IPv6）、三命令 handler 核心逻辑（直连与隧道两种挂法）、UDP 中继帧封装、`ServeProxyOnTunnel` 的 SOCKS5/HTTP 首字节分流；`pp_listener.go` 的 PROXY protocol v1/v2 剥离；`proxyclient.go` 的链式上游（`ProxyClient`/`HttpConnectClient`/`Socks5Client`/`CreateSocks5UDPClient`）。留在 internal/apps：L;R 握手、`GlobalPortRegistry`、`globalBindManager`、DNS UDP→TCP 旁路、`:mux`/`:s5s` 注册表与组装、`proxyserver.go` 的独立服务端组装（可后续再议）。拆分以"apps 编译期零行为变化"为准，handler 逻辑通过参数注入依赖（dialer/ACL/日志）而非引用 apps 配置。

**Blocked by:** 01

**Status:** done

- [x] pkg/socks5：编解码（握手/请求解析 CONNECT·BIND·UDP ASSOCIATE/响应，ATYP IPv4+IPv6）+ 三 handler 原语（直连与隧道两种挂法）+ UDP 中继帧 + SOCKS5/HTTP 首字节分流（ServeProxyOnTunnel）+ pp 剥离（pp.go + PROXY v2 构造/解析）+ HTTP 代理握手（HandleHTTPProxyHandShake/DelHopHeaders 单一来源）
  - 评审补记：UDP 的**直连**挂法 handler（handleDirectUDPAssociate）因与 termout.ProgressStats 流量统计深度耦合留 internal/apps（ADR-0006 明文 termout 属编排层）；CONNECT/BIND 的直连与隧道挂法、UDP 的隧道挂法均已迁出。
- [x] 链式上游 client 族迁入（proxyclient.go：ProxyClient/HttpConnectClient/Socks5Client/CreateSocks5UDPClient/ParseProxyURL/链式解析/SplitProxyChain）；BindManager/DNSForwardHook 经 Socks5uConfig 注入（globalBindManager 与 forwardDNSOverTCP 留 apps 胶水文件 socks5apps.go）；依赖 termout 的 ByCommandline/ByArgs 留 apps（proxyclient_apps.go）
- [x] internal/apps 改调 pkg/socks5，socks5 全部既有测试原地回归全绿（s5c/s5s/mux_tunnel 特征化测试）；netx 新增 IsExpectedNetClose/BidirectionalCopy 收口共享拷贝语义
- [x] handler 原语不出现对 AppNetcatConfig/包级全局的依赖（deps_invariants_test.go 闭包断言编译期+测试期验证；白名单补 socks5→secure 边，源于链式上游协商）
