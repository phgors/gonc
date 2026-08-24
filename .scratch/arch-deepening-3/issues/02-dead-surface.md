# 02 · 死面清算：不可达分支与死返回值

Status: todo
Blocked by: 01

## 问题（报告候选 4）

- runDialMode 的 localbind 分支不可达（唯一设 localbind 的构造器都被更早分派走），死代码携带 netx 控制钩子知识与 proxy 绕过陷阱。
- 信令 seam exchange 的 keepAlive 返回值：core 产出、两 adapter 透传、两调用方全丢弃——seam 上的虚构面。

## 方案

①localbind 分支删除（未来 dial 期绑定走 ProxyClientConfig.LocalAddr）；②keepAlive 返回从签名删除（core/两 adapter/两调用方五处机械）。

## 验收

- [ ] runDialMode 无 localbind 分支，grep 复核不可达证明仍成立
- [ ] exchange 三返回值，两 adapter/两调用方同步
- [ ] go build / go test 全绿
