---
status: accepted
---

# 穿透执行器第三步不做：BoundUDPConn 重建协议不整体内化

arch-deepening 票 05 遗留的第三步评估（arch-deepening 票 05），现予裁决：**不做**。

第三步原定两件事，逐一查证：

1. **relay 所有权单点**——经查证已经单点，无需手术：easyp2p 内部对 relay 零关闭点（grep 复核），穿透执行器的六处 `buconn.Close()` 全部以 `keepOpen=true` 包装关闭（`BoundUDPConn.Close` 见 keepOpen 护栏即跳过底层），底层 relay 连接的唯一关闭方是 apps 的 `dialP2P`（按 `RelayUsed` 决定）。唯一残留是 `EasyP2PMPOptions.RelayConn` 的失实注释（声称「可能在穿透清理中被关闭」，与行为冲突，按注释纪律以 bug 论），已随本 ADR 修正为如实契约：调用方独占、easyp2p 从不关闭。
2. **BoundUDPConn 重建协议内化**（SetSupportRebuild 时序 / Rebuild 换 socket / 命中后 TTL 复位 / SetRemoteAddr 重绑整体收进 socket 层或独立 punch-socket 模块）——不划算：
   - 重建协议的**唯一生产消费者**是 UDP 穿透执行器（secure 侧两处 BoundUDPConn 用法均不开重建）；为单消费者改 netx 接口是假想 seam（一场刚把各包假想 seam 清扫干净，不再引入）。
   - 执行器本就是「打洞机制」的既定归宿：读/写双协程、pickOnce、forceRebind 的并发编排与重建协议强耦合，拆出 punch-socket 只是把知识搬家而非删除（deletion test 不通过）。
   - 该区域的护航只有真 socket 成对测试（p2p_context_test + 票 05 冻结测试），无进程内确定性测试网，重构回归风险高、收益仅为对调用方隐藏四条时序事实。

## Considered Options

- 小步内化（构造参数收 SetSupportRebuild、`MarkPunched()` 合并 SetRemoteAddr+TTL 复位）——否决：仍是为单消费者扩接口，四条事实合并成两条，收益不抵面。
- 整体收编（punch-socket 模块吞读/写协程）——否决：并发敏感区大搬家，护航网撑不住。

## Consequences

- 重建协议的调用方必知事实保持现状，以其在执行器 godoc 不变量行与 UDPConn.go 注释为锚。
- 记录一个重启触发条件（未来架构扫描若重提本项，先查这两条）：出现第二个需要重建协议的消费者；或 keep-open + 中继回退组合的遗留问题需要治理——现状观察：`dialP2P` 在 `RelayUsed=true` 时不关 relay，keep-open 重试循环下每个周期疑似遗留一个 relay 客户端（SOCKS5 控制连接与 UDP socket 未验证 FD 级回收），该组合罕见、暂不治理。
