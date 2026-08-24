# arch-deepening · 架构深化战役

Status: done
Completed: 2026-08-24（七票全部落地，ADR 0010 入册）
Created: 2026-08-24（架构扫描报告 architecture-review-20260824-152713.html，七候选全数采纳）

## 目标

把架构扫描定位的七个深化机会按依赖顺序落地。词汇表用 /codebase-design（module/interface/depth/seam/adapter/leverage/locality），
领域语言用 CONTEXT.md。ADR-0005~0009 已裁面不复诉。

## 已锁定的共识（grilling 全推荐通过）

1. **顺序**：01 套件收拢（DoNegotiation 合入口搭车）→ 02 nat-check → 03 easyp2p 面 → 04 SOCKS5 分家 → 05 执行器契约 → 06 god-struct 增量步 → 07 清扫收尾。每票独立提交。
2. **01 深模块安家 secure**：意图 → NegotiationConfig 单一构造入口；证书/SNI 接线留在调用点。连带：DoNegotiationContext 对未知 SecureLayer 报错；删 write-only 的 NegotiatedConn.MQTTHello* 字段。落 ADR。
3. **02**：easyp2p.STUNResult 增加 Server 字段（探测自带标识，消灭 Index 回表同源约定）；apps 报告结构体拥有打印，addressesPrint 复制版删除。
4. **03**：只未导出化（34 符号），三朝代命名不改；回环信令 adapter 驱动 dialP2P 链路的进程内特征化测试列入验收。
5. **04**：同包拆文件（客户端/隧道数据面/:s5s/BIND 池）+ 端口仲裁 acquire/release 深模块，GlobalPortRegistry 转未导出；globalBindManager 同款随行。
6. **05**：第一二步（冻结 p2pInfo 深拷贝 + AttemptResult{Conn, RelayUsed, Err} 替代 bool + 主循环一问一答）随战役做；第三步（relay 所有权单点 + BoundUDPConn 协议内化）做完二后单独评估，可能落「不做」ADR。
7. **06 增量步**：运行期状态出仓 + 交付点 stdio 注入 + 交付点测试；52 字段全量重组不做。
8. ADR 纪律：只有 01 落 ADR；05 第三步若否决再议。

## 依赖边

02..07 依序（07 收尾兼清扫；DoNegotiation 合入口在 01 内完成）。
