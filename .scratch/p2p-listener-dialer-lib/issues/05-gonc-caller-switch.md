# 05 — gonc 呼叫侧切换新门面

**What to build:** gonc 编排层的呼叫侧（拨号/会合路径）改走 `p2p.Dial` 门面，apps 层不再直接触碰打洞与会合部件。CLI 旗标与用户可见行为（进度行、状态输出、连接语义）不变。

**Blocked by:** 03 — Options 与事件回调全套；04 — RelayDialer 通用缝.

**Status:** done

- [x] 呼叫侧拨号经 `p2p.Dial` 完成，apps 层不 import 打洞/会合内部件
- [x] SOCKS5 中继经 RelayDialer 适配器注入，`--relay-fallback` 行为不变
- [x] 既有呼叫侧测试全绿，用户可见输出与切换前一致


> 实施备注：非 hello 的旧对称直拨形态（双方不经会合直接地址交换）无门面对应物，本票保持既有内部链路，待 06 号票随等待侧切换一并收口（届时旧链路整体消亡）。