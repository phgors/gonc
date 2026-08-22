# 命令参考：nat-check

```text
gonc nat-check [旗标]
```

用 STUN 探测各网络出口的公网映射与 NAT 类型，**不建立会话**。连通失败时先分清是哪侧网络的问题：两端各跑一次，对比输出。

```bash
gonc nat-check                          # 全部出口
gonc nat-check --local 192.168.1.5:0    # 指定网卡
gonc nat-check --stun stun.a,stun.b     # 自定义 STUN 列表
```

## 旗标

| 旗标 | 说明 |
| --- | --- |
| `--stun <list>` | STUN 服务器列表，逗号分隔、`@文件` 或 URL |
| `--udp` | 探测 UDP 出口（默认探测全部） |
| `--ipv4` / `--ipv6` | 仅 IPv4 / IPv6 |
| `--local ip:port` | 指定出口网卡/本地绑定 |

## 输出怎么读

每个出口一行：网络（tcp/udp）、LAN 地址、NAT 公网映射与 NAT 类型（easy/hard/symm）。`easy` 对更容易直连；两端都是 `symm` 时直连概率低，建议准备[中继回退](../guide/p2p.md#旗标会合与路由)或使用[会合形态](../guide/p2p.md#旗标会合与路由)。
