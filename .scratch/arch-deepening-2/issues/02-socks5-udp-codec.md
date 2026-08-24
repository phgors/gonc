# 02 · SOCKS5 UDP 编解码 + 长度前缀收进协议层

Status: todo
Blocked by: 01

## 问题

- SOCKS5 UDP 报头 parse/build 各存三份：socks5client.go:600-648/704-716、socks5_tunnel.go:772-818/891-923、proxyserver.go:476-515/570-592；自称「协议层」的 socks5proto.go 偏偏不拥有这一帧。
- 三方言已漂移：client 的 ReadFrom 按 PacketConn 语义截断进调用方缓冲（socks5client.go:656-661），另两处对异常包静默 continue。
- 隧道侧 2 字节长度前缀成帧散在 socks5_tunnel.go 四处（:320,:355,:392,:735）。

## 方案（已裁定）

- 报头 parse/build + 长度前缀成帧两件套沉进 socks5proto.go 未导出函数族（挨着 parseHostPortToSocksAddr）。
- **搬家不改行为**：parse 只返回（报头字段、数据段偏移、err）；截断/丢弃语义留各调用点。三方言先特征化钉死（IPv4/IPv6/DOMAINNAME/畸形包/截断行为逐格表驱动）再换装。

## 验收

- [ ] 特征化测试先钉三方言现行为（表驱动，含漂移点各自断言）
- [ ] 三消费方全部换装 socks5proto 单一来源，原内联拷贝删除
- [ ] 长度前缀读写四处收编为成帧助手
- [ ] 特征化断言不改全绿（行为保持验证）
- [ ] go build / go test 全绿
