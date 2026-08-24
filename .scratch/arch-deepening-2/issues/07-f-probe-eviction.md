# 07 · F 票补做：acl.ResolveAddrWithACL 探针出仓（注入化）

Status: done
Blocked by: 06

## 问题

- 第二轮扫描候选 F（当时裁「随 SOCKS5 家族下次触及顺势做」）被用户推翻，现补做。
- `ResolveAddrWithACL` 在「resolve」名下内联 `net.DialUDP` 真网络探测（match 循环 3.3 步），acl 包因此带隐藏网络副作用、循环策略（本地优先序/懒检回退）不可裸测。

## 方案（已裁定，Round-1 grilling Q6 原形）

- acl 出 `RouteProbe` 类型（local, remote）→（localIP, ok）：探测语义收签名，通配绑定由探针返回内核选定 IP。
- `ResolveAddrWithACL` 加 `probe RouteProbe` 参数；循环、优先级与懒检留在 acl（六调用点同政策的单一归宿，纯逻辑化）。
- 生产探针 `dialUDPRouteProbe` 归 apps（routeprobe.go）：UDP connect 仅查路由不发包——acl 自身零网络 IO，双 adapter（生产 DialUDP/测试脚本探针）坐实 seam。

## 验收

- [x] acl 包生产路径零网络 IO（DialUDP 移出，grep 复核）
- [x] 六调用点（proxyserver ×5 + socks5_tunnel ×2，共 6 处调用线）注入 dialUDPRouteProbe；SOCKS5 e2e 特征化不断言改全绿（行为保持）
- [x] 裁决类既有测试（acl_test/allowlist_test 三处）改用恒成功测试探针
- [x] 策略裸测四用例：本地优先序（高优全败才降级、命中即止不多探）/懒检被拒候选零探测/探测穷尽双语义（无拒=不可达、全拒=denied）/通配本地回填探针选定 IP
- [x] go build / go test 全绿

## Comments

- 2026-08-25 协议族跳过分支（isFamilyMatch）经公共面不可测：单地址入口的候选要么直解析要么 DNS，无法注入 v4+v6 混合候选——该三行守卫保持原样，不为此扩接口。
- 2026-08-25 probeRecorder 的键形如 "local->remote"（local 为 nil 时 %v 输出 "<nil>"），测试内以字面量对齐。
- 2026-08-25 与候选 F 原方向（探测与优先环整体出仓 apps）的差异记因：Round-1 已接受推荐为「probe/priority 环节注入 resolver 由 apps 持有」——注入形态下政策循环留在 acl 单点，避免六调用点重复政策或新造浅包装（deletion test：selectAddrPair 包装通不过）。
