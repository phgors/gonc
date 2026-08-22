# 15 — 信令 seam：双 adapter

**What to build:** 信令操作（订阅主题/发布载荷/带因等待匹配消息）成为窄接口：真实 MQTT adapter 与确定性内存回环 adapter 各一。库内全部消费方走接口；回合同步、能力协商、交换失败/超时/取消路径经内存回环获得注入测试。两个 adapter 才坐实这条 seam。

**Blocked by:** 14 — easyp2p 尝试执行器

**Status:** done

- [x] 信令接口落地，库内消费方全部走接口，broker 重试/风暴策略收回一处
- [x] round>0 的回合同步有内存回环配对测试（此前不可测）
- [x] 交换失败/超时/取消路径可注入并测试
- [x] 真实 MQTT 路径冒烟可用（手动一次，经公共 broker 双会话交换 SMOKE OK）
