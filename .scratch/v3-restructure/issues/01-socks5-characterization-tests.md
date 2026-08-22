# 01 — SOCKS5 特征化测试网

**What to build:** 在动任何刀之前，为全部保留的 SOCKS5 行为织一张安全网：独立 SOCKS5 服务端（CONNECT 握手、用户名/密码鉴权、ACL 出网解析）、SOCKS5 客户端（经代理出网）、UDP ASSOCIATE 与 DNS 转发、以及隧道内 SOCKS5（多路复用流承载 SOCKS5）——全部用内存管道对打，不依赖真实网络、真实代理或真实 broker。对当前代码全绿，形成后续裁剪与重构的验收基线。

**Blocked by:** None — can start immediately.

**Status:** ready-for-agent

- [ ] SOCKS5 服务端 CONNECT 握手、鉴权成功/失败、ACL 拒绝路径有特征化测试
- [ ] SOCKS5 UDP ASSOCIATE 与 DNS-over-TCP 转发有特征化测试
- [ ] 隧道内 SOCKS5（多路复用流上的 SOCKS5 会话）有端到端内存测试
- [ ] 全部测试不依赖真实网络/真实代理/真实 broker
- [ ] `go test ./...` 全绿，作为后续每张裁剪票的对照基线
