# 03 — Options 与事件回调全套

**What to build:** 库的可配置面：Options 覆盖会话密钥与 salt（默认值齐全）、并发接纳上限（默认 16）、协商套件配置透出；四个可选事件回调（OnListenReady/OnAdmit/OnAdmitDone/OnPeerConnected，nil 不触发）；单发接纳由宿主 Accept 一次后自行 Close、库不做自动关闭。派生算法固定并文档化。

**Blocked by:** 02 — 门面 tracer 弹.

**Status:** ready-for-agent

- [ ] Options 各字段默认值齐备，零配置可用
- [ ] 密钥/salt/并发上限/协商套件可覆盖且有测试钉住默认值
- [ ] 四个事件回调在对应时机触发，nil 时零开销
- [ ] 单发接纳 = 宿主 Accept 后自行 Close 的语义有测试
- [ ] 派生算法与默认行为在库内文档写明
