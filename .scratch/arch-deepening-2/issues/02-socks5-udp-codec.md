# 02 · SOCKS5 UDP 编解码 + 长度前缀收进协议层

Status: done
Blocked by: 01

## 问题

- SOCKS5 UDP 报头 parse/build 各存三份：socks5client.go / socks5_tunnel.go / proxyserver.go；自称「协议层」的 socks5proto.go 偏偏不拥有这一帧。
- 三方言已漂移：client 的 ReadFrom 按 PacketConn 语义截断进调用方缓冲，另两处对异常包静默丢弃。
- 隧道侧 2 字节长度前缀成帧散在 socks5_tunnel.go 四处。

## 方案（已裁定）

- 报头 parse/build + 长度前缀成帧两件套沉进 socks5proto.go 未导出函数族。
- **搬家不改行为**：parse 只返回（报头字段、数据段偏移、err）；截断/丢弃语义留各调用点。三方言先钉死再换装。

## 验收

- [x] 表驱动钉死统一语义：parse 八格（IPv4/IPv6/域名/FRAG 透传/四种畸形）、build 四格（三 ATYP 精确字节 + 超长域名拒绝）、build→parse 往返、成帧五格（往返/空帧/读写超长/截断流）
- [x] 客户端方言 net.Pipe 直驱钉死（源地址还原/NameUDPAddr 保真/超缓冲截断/畸形上抛/写侧拼装 UDPAddr+NameUDPAddr 目标）
- [x] 三消费方全部换装 socks5proto 单一来源，原内联拷贝删除（parse ×3、build ×3、成帧 ×4）
- [x] 三条 e2e UDP 特征化（s5c/s5s/mux_tunnel）跑新编解码不断言改全绿（行为保持验证）
- [x] go build / go test 全绿

## Comments

- 2026-08-25 parseHostPortToSocksAddr 随迁 socks5proto.go（build 的 ATYP 判定单一来源，socks5client.go 原定义删除）。
- 2026-08-25 成帧读侧统一后的两处漂移记录：①帧体超时处置原一处断流一处续跑，统一为「超时续跑 + 流关闭/空帧/超长按哨兵分类」——ctxRoot 取消与对端流关闭仍兜底退出，与现存隧道侧一致；②read 的「长度超缓冲」检查在 65535 缓冲下原本是死分支（uint16 装不下超过 65535 的值），helper 保留该检查以支撑小缓冲调用方与测试面。
- 2026-08-25 客户端 ReadFrom 的 NameUDPAddr.Address 构造从 Sprintf("%s:%d") 改 JoinHostPort——仅影响「DOMAINNAME 字段内填 IPv6 字面量」这类不可达角落（原格式无法被下游 SplitHostPort 解析，新格式可解）；快路径行为不变。
- 2026-08-25 帧读侧两处原有的「长度前缀错误/帧体错误」双份日志合并为单条（日志文本非行为）。
