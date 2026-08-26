# p2p 库开发文档

顶级包 `github.com/threatexpert/gonc/v3/p2p` 把 NAT 穿透能力收拢为仿 `net`
包的监听/拨号门面：等待侧 `p2p.Listen` 得到常驻 `Listener`、循环 `Accept()`
接纳对端；呼叫侧 `p2p.Dial` 一步拿到协商完毕的连接。术语（监听/拨号、接纳
器、中继拨号器）见 `CONTEXT.md`；裁决见 `docs/adr/0014` 与 `docs/adr/0015`。

库是独立 Go module（`p2p/go.mod`，ADR-0015）：目录自持依赖、可单独
`go test ./...`，将来整体迁出为独立仓库只改 module 路径；gonc 经根模块
的 `replace` 消费，导入路径不变。

库不裁决密钥材料与部署设施：`SessionKey` 与 `Salt` 必填（缺失即
`ErrMissingSessionKey` / `ErrMissingSalt`）、会合主题前缀
（`WaitTopicPrefix`）与诊断日志器（`Logger`）均由调用方决定；默认服务器
清单只含中立公共设施（公共 broker 与 STUN），品牌自有服务器由调用方经
`WithSessionSettings` 追加；库零 `internal/` 依赖（`termout` 永不进库）。

本页四部分：使用指南（最小示例，与库内测试同构）、API 参考、Options
默认值表、事件时序与错误语义。

## 使用指南

可运行示例随库分发：`example_test.go`（godoc 示例，与本页同构）与
`examples/echo`（双端回显 demo：等待侧 `go run ./examples/echo -listen
-key <key>`，呼叫侧 `go run ./examples/echo -key <key>`）。

### Dial 侧最小示例（呼叫方）

```go
conn, err := p2p.Dial(ctx, p2p.Options{
    Network:    "tcp",
    SessionKey: "双方约定的会话密钥",
    Salt:       "双方约定的会合 salt",
})
if err != nil {
    return err
}
defer conn.Close()
conn.Write([]byte("hello\n")) // 返回前已完成安全协商，可直接读写
```

### Listen 侧常驻示例（等待方，同构测试 `TestFacadeParallelAdmissionStress`）

```go
ln, err := p2p.Listen(ctx, p2p.Options{
    Network:    "tcp",
    SessionKey: "双方约定的会话密钥",
    Salt:       "双方约定的会合 salt",
})
if err != nil {
    return err
}
defer ln.Close()
for {
    conn, err := ln.Accept()
    if err != nil {
        return err // ctx 取消或 Close 后
    }
    go func(c *p2p.Conn) {
        defer c.Close()
        // 读一行 → 回显一行（与测试同构）
        line, _ := bufio.NewReader(c).ReadString('\n')
        c.Write([]byte("echo:" + line))
    }(conn)
}
```

### 单发接纳写法

`net.Listener` 的习惯语义：宿主 `Accept` 一次后自行 `Close`，库不做自动
关闭的隐式魔法（同构测试 `TestSingleAdmissionHostClose`）。

```go
ln, _ := p2p.Listen(ctx, opts)
conn, err := ln.Accept() // 阻塞至首个对端接入
if err != nil { return err }
ln.Close()               // 单发：宿主显式收摊
defer conn.Close()       // 已交付连接不随 Listener 关闭，生命周期归宿主
```

### 中继注入写法

穿透失败时经中继回退：实现 `RelayDialer`（如 gonc 侧的 SOCKS5 适配器）
注入。`RelayFallback=true` 为「先直连探测后中继探测两轮合并，直穿可用
则不用中继」；`false` 为探测全程走中继。

```go
conn, err := p2p.Dial(ctx, p2p.Options{
    SessionKey:  key,
    Salt:        salt,
    RelayDialer: myRelayAdapter{}, // 库不感知具体中继协议
    RelayFallback: true,           // --relay-fallback 同款语义
})
```

契约：`DialPacketConn` 返回的通道必须支持 deadline 族方法（执行器以过期
deadline 打断共享通道的阻塞读循环），且未被最终连接承载时由库关闭
（未用即关）。

## API 参考

| 符号 | 说明 |
|---|---|
| `Listen(ctx, Options) (*Listener, error)` | 启动等待侧端点：建会合信令会话后常驻等待；内部由接纳器实现（长订阅、按 tid 认领、并发流水线，ADR 0013） |
| `(*Listener).Accept() (*Conn, error)` | 阻塞返回协商完毕、携带 tid 元数据的连接；`Close` 或 ctx 取消后返回错误（包装取消原因） |
| `(*Listener).Close()` | 停止等待并回收接纳器；在飞流水线随 ctx 取消终止，尚未 Accept 的已建连接被丢弃关闭 |
| `Dial(ctx, Options) (*Conn, error)` | 发起一次 P2P 会话拨号：会合（SYN/ACK 交换取 salt）→ 穿透 → 协商，一步返回就绪连接 |
| `Conn` | 内嵌 `net.Conn`（可直接读写）；`Tid()` 对端标识、`ShortTid()` 日志短形、`Negotiated()` 协商层（`IsUDP`/`AddOnClose` 等宿主接线面）、`Info()` 建连元数据（对端地址、是否中继承载、实际网络协议、协商前连接） |
| `Options` | 全部配置输入；`SessionKey`/`Salt` 必填（库不持默认密钥材料），其余见默认值表 |
| `ErrMissingSessionKey` / `ErrMissingSalt` | 必填输入缺失的哨兵错误（`Listen`/`Dial` 入口即返回，不静默落入默认） |
| `RelayDialer` | 中继缝接口：`DialPacketConn(ctx) (net.PacketConn, error)`；命名不带协议字样，为 TURN/ICE 方向预留同一道缝 |
| `NewLoopbackSignalHub()` / `DefaultSessionSettings()` / `WithSessionSettings()` | 进程内回环信令与每会话设置（STUN/broker 清单），测试与特殊部署注入面 |

派生算法（固定，不随配置变化）：

- 会合主题 id：`SHA256(salt ‖ MD5(会话密钥))` 前 16 位 hex，前缀由
  `Options.WaitTopicPrefix` 提供（调用方决定，gonc 侧约定值
  `nat-exchange-wait/`；空串为无前缀）；
- 打洞载荷指纹：`SHA256("gonc-p2p-payload" ‖ MD5(会话密钥))` 前 8 字节
  （TCP 侧取 8 位 hex 形态）；
- 信令信道加密钥：`SHA256("nc-p2p-tool" ‖ salt ‖ 会话密钥)` 32 字节。

两侧使用相同（密钥、salt、主题前缀）输入即得相同派生结果；不开放自定义派生函数。

## Options 默认值表

`SessionKey` 与 `Salt` **必填**（库不持默认：公开默认密钥意味着任何知道它
的人都能加入会话，密钥材料归调用方裁决；缺失即哨兵错误）。其余字段默认：

| 字段 | 默认 | 说明 |
|---|---|---|
| `Network` | `"tcp"` | 传输网络，`"tcp"` 或 `"udp"` |
| `WaitTopicPrefix` | `""`（无前缀） | 会合主题前缀，原样拼在派生 id 前；两侧一致才会合（gonc 侧约定 `"nat-exchange-wait/"`） |
| `LocalBind` | `""` | 本地绑定地址，空由执行器自选 |
| `LocalIP` | `""` | 连信令 broker 的源地址（ip-only） |
| `CipherSuite` | `"tls"` | `tls`（PSK + 会话密钥派生 ECDSA 证书互验）/ `ss`（ECDHE）/ `plain`（沿用协商快照的构造期决策）；经会合控制段送达等待侧 |
| `NegotiationCfg` | `secure.NewNegotiationConfig()` | 协商旋钮快照（TLS/DTLS/KCP 等），逐会话拷贝互不渗透 |
| `MaxInFlight` | `16` | 等待侧并发接纳上限（仅 Listen 消费）；超限丢弃由呼叫端 15 秒会合超时 + 重试兜底 |
| `Logger` | 静默（`io.Discard`） | 诊断日志器：库经其 writer 输出带子系统标签（`[P2P]`/`[MQTT]` 等）的日志行，时间戳等行装饰请在 writer 层提供（库不依赖 `internal/termout`） |
| `NewSignal` | `nil`（生产自建真 MQTT） | 信令源工厂；测试注入回环 hub 即可进程内驱动全链 |
| `RelayDialer` | `nil`（无中继） | 中继拨号器 |
| `RelayFallback` | `false` | 中继仅回退形态 |
| `OnListenReady` / `OnAdmit` / `OnAdmitDone` / `OnPeerConnected` | `nil`（不触发） | 四个可选事件回调，宁少勿多（将来加事件是兼容变更，删不是） |

默认值由 `TestOptionsDefaults` 钉死，变更默认值须连同本表与测试一起改。

## 事件时序

```
Listen 侧                                     Dial 侧
─────────                                     ────────
Listen 返回前  OnListenReady
（对端拨入，按 tid 认领）
              OnAdmit(tid) ──────────────┐    Dial(ctx, opts)
（建连：穿透 + 协商完毕）                │      会合 → 穿透 → 协商
              OnPeerConnected(conn)      │    Dial 返回前 OnPeerConnected(conn)
              OnAdmitDone(tid, nil)      │    Dial 返回 *Conn
Accept 交付 ← conns 通道                  │
（接纳失败时 OnAdmitDone(tid, err)，无连接交付）
```

- `OnAdmit` / `OnAdmitDone` 仅 Listen 侧触发；`OnPeerConnected` 两侧都触发
  （Listen 在 Accept 交付前、Dial 在返回前）。
- tid 贯穿三事件与 `Conn.Tid()`，同一条会话两侧取值相同；等待侧的每对端
  进度呈现（`Admitting peer <tid6>…` → `Connected to: <addr>`）即由该锚点
  接续。
- 单发接纳 = 宿主 Accept 一次后自行 Close；常驻 = 循环 Accept 至 ctx 取消。

## 错误语义

- **配置错误前置**：必填输入缺失（`ErrMissingSessionKey`/`ErrMissingSalt`）
  与套件名拼错（`unsupported cipher suite: …`）都在 `Listen`/`Dial` 入口
  即报错，不会静默落入任何默认。
- **会合超时**：呼叫侧 15 秒窗口内未收到 ACK 报
  `timeout waiting for remote data exchange…`（Dial 侧包装为
  `p2p dial: rendezvous: …`）。
- **穿透失败**：执行器穷尽规划器全部尝试后报打洞失败；注入了中继且回退
  开启时先直连后中继两轮。
- **取消**：ctx 取消时拨号/接纳路径返回取消原因（可能带上下文包装，
  如 `p2p dial: rendezvous: … context canceled`）；`Accept` 在 `Close` 后
  返回包装取消原因的错误。
- **中继**：`DialPacketConn` 失败使本次建连失败；穿透成功且未用中继时
  中继通道被库关闭（未用即关），宿主无需关心。
- **连接生命周期**：`Accept`/`Dial` 返回的连接归宿主所有，库不自动关闭；
  协商失败时底层连接由库关闭、错误上抛。
