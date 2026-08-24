# 04 · 会合信令 seam 贯通，dialP2P 全链进程内可驱动

Status: done
Blocked by: 03

## 问题

- 信令 seam（MQTT 生产 + 回环测试双 adapter，非假想）只盖穿透段：会合入口 MqttWaitSession/MQTTHelloSession 硬构造 MQTT 会话，回环 hub 够不着 SYN@/ACK@/salt/cs 协议，两入口全库零测试。
- dialP2P 的重试节奏、中继回退排序、错误上报时序、未用中继清理是全库风险最高逻辑，零覆盖；回环特征化测试只能绕道从 p2pSecureNegotiation 半程切入。
- CONTEXT.md 缺「会合」词条（architecture.md 时序图已在用）。

## 方案（已裁定）

- 会合入口加可选 `signal SignalingSession` 参数，镜像 EasyP2PMPOptions.Signal 既有契约：nil 时自建 MQTT 并负责关闭；非 nil 归调用方、无论成败不关闭。协议逻辑仍单源于 easyp2p。
- apps `P2PSessionOptions` 加 `NewSignal` 信令源（每次拨号尝试供给一个会话，会合段与穿透段共用、随尝试关闭——工厂形态保 KeepOpen 重试安全）。
- 回环特征化测试扩为 dialP2P 全链。
- CONTEXT.md 入册「会合（rendezvous）」词条。

## 验收

- [x] 两会合入口接受注入（ownsSignal 护栏：自建才关、注入永不关）；nil 路径行为不变（生产 MQTT 不受影响，go doc 契约入册）
- [x] 回环全链测试落地：TestDialP2PFullChainOverLoopbackSignal——双端 dialP2P 经回环 hub 跑通 会合（SYN@/ACK@/salt）→ 穿透（规划器+TCP 执行器）→ ss 协商 → 双向字节互传，0.2s 进程内收官
- [x] cs 套件键全链钉死：hello 端广播 cs=ss、wait 端读校验并按 ss 协商成功
- [x] 未用中继清理钉死：双端各配进程内 SOCKS5 中继（FallbackRelay 形态），直穿成功后两条控制连接均观测到关闭
- [x] CONTEXT.md「会合（rendezvous）」词条入册
- [x] go build / go test 全绿

## Comments

- 2026-08-25 NewSignal 取工厂形态而非单会话字段：dialP2P 每次尝试 `defer mqttSignalSession.Close()`，KeepOpen 重试循环下单会话字段会在第二次尝试时拿到已关闭会话；工厂（每次尝试供给一个）与生产自建语义等价且无此陷阱。
- 2026-08-25 测试首跑两处修正实录：①ProxyClientConfig.Network 空串直传拨号报 unknown network（构造器在真实链路会填，测试直构须自带 Network:"tcp"）；②relayConn 非 nil 且非 FallbackMode 是 --relay 强制中继形态（探测全走中继、无直连候选）——「直穿成功+中继未用」场景须 FallbackRelay=true（--relay-fallback 同款两轮探测合并）。
- 2026-08-25 会合入口的 broker 日志行加 srvIndex 界外护栏（回环 adapter 的 srvIndex 与 settings.MQTTBrokerServers 无对应关系，防测试 ctx 下列表为空时越界）。
- 2026-08-25 ADR 0011 记录的「keep-open+中继遗留 relay 客户端」观察条件未被本测试触及（单次拨号、清理路径已钉）；KeepOpen 循环级覆盖留待后续（runP2PSession 仍需注入面以外的宿主回调协作）。
