# 常用场景

从最简单的互连到内网穿透的完整示例。命令细节见[命令参考](guide/p2p.md)。

## 两台内网机器互连

```bash
gonc p2p .                       # 一侧生成强会话密钥并打印
gonc p2p MyStr0ngK3y             # 双方各自执行（同一个密钥）
```

建立后 stdio 双向桥接，Ctrl-C 时两端干净收尾。管道用法：

```bash
echo hello | gonc p2p MyStr0ngK3y          # 发送
gonc p2p MyStr0ngK3y | tee received.txt    # 接收
tar c . | gonc p2p MyStr0ngK3y             # 传目录（对端 gonc p2p key | tar x）
```

## 无法同时在线：会合形态

一侧常驻等待，另一侧上线即连：

```bash
gonc p2p @psk.txt --wait          # 等待侧（最长 30 分钟）
gonc p2p @psk.txt --hello         # 发起侧：先打招呼再连接
```

## 同网段：LAN 发现

```bash
gonc p2p @psk.txt --lan                        # 组播握手直连
gonc p2p @psk.txt --p2p-with-lan               # 常规 P2P 与 LAN 发现并发竞速
gonc p2p @psk.txt --lan-passive                # 长期在线应答端的低频模式
```

`--p2p-with-lan` 与 `--wait` 组合为被动服务形态（要求 keep-open 语义的宿主应用，如 `--link` 隧道入口）。

## 链路隧道与 linkagent {#链路隧道与-linkagent}

让浏览器等普通应用直接享用 P2P 链路：

```bash
# 内网机器 A（出口端）：常驻作对端出口
gonc p2p @psk.txt --linkagent

# 机器 B：本地 1080 开 SOCKS5 入口，浏览器代理指向 127.0.0.1:1080
gonc p2p @psk.txt --link 1080
```

- `--link` 支持 `1080`（本地端口）、`L;R`（两端不同端口）与 `s5://` 形态。
- 多条流复用一条加密连接（mux，smux），避免每流一次穿透与握手。
- 隧道内 SOCKS5 同样受 `--acl` 约束。

## 恶劣网络：中继回退

```bash
gonc p2p @psk.txt --relay-fallback socks5://user:pass@relay.example.com:1080
```

穿透失败后自动经此 SOCKS5 中继转发。也可自建中继：

```bash
gonc socks5 server 1080 --auth user:pass123456 --udp
```

## 独立 SOCKS5 服务端

```bash
gonc socks5 server 1080 --auth user:pass123456 --udp
gonc socks5 server 1080 --tls --psk Str0ngK3yA
gonc socks5 server 1080 --acl acl.txt --upstream socks5s://1.2.3.4:3080?psk=key1
```

ACL 文件示例见仓库 `acl-example.txt`。UDP ASSOCIATE 与 DNS 转发用 `--udp` 开启。

## 经代理出网

```bash
gonc socks5 client --proxy socks5://user:pass@1.2.3.4:1080 example.com 443
```

stdio 与目标双向桥接，可与其他命令组合成代理链的可编程一环。

## 连不上时的自诊

```bash
gonc nat-check                       # 双方各跑一次，对比 NAT 类型
gonc p2p @psk.txt --report-url https://your.api/report -P   # 实时查看阶段/候选/路径
```

状态上报的 JSON 载荷含阶段（wait/connecting/negotiating/connected/disconnected/error）、网络、模式（P2P/Relay/LAN）与对端地址。
