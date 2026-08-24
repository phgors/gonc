# 02 · 死面清算：不可达分支与死返回值

Status: done
Blocked by: 01

## 问题（报告候选 4）

- runDialMode 的 localbind 分支不可达（唯一设 localbind 的构造器 NatCheck/P2P 都被更早分派走），死代码携带 netx 控制钩子知识与 proxy 绕过陷阱。
- 信令 seam exchange 的 keepAlive 返回值：core 产出、两 adapter 透传、两调用方全丢弃——seam 上的虚构面。

## 方案

①localbind 分支删除（未来 dial 期绑定走 ProxyClientConfig.LocalAddr）；②keepAlive 返回从签名删除（core/两 adapter/两调用方/一测试调用方机械同步）。

## 验收

- [x] runDialMode 直拨 proxyClient.DialTimeout，死分支与 netx 控制钩子知识随删（注释留不可达证明与替代面指引）
- [x] exchange 三返回值：接口、core 签名与全部 11 个 return、两 adapter、p2p 两调用方、p2p_context_test 一调用方同步
- [x] go build / go test 全绿

## Comments

- 2026-08-25 keepAlive 返回的语义本属 core 的「发布后保活时长」内部状态（signalPublishKeepAlive），误升到 seam 签名；删除后 core 内部照旧，仅 interface 面与真实消费对齐。
