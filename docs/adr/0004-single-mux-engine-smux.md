---
status: accepted
---

# mux 引擎定于 smux，弃 yamux

多路复用层原本双引擎并存（`VarmuxEngine` 运行时切换 yamux/smux）。定于 smux：KCP/UDP 场景下更常用，且单引擎免掉一个假设性 seam——没有任何行为真正跨两个 adapter 变化。若未来出现实测差异需求，按"两个 adapter 才是真 seam"的标准再评估。
