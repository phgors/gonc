# 03 · 监听/拨号管线：全库最大零覆盖面

Status: todo
Blocked by: 02

## 问题（报告候选 1）

runListenMode/startTCPListener/retrySocks5Bind/startUDPListener 零执行；BIND 重绑舞步（accept 错→重 BIND）最精巧的重试逻辑零覆盖。

## 方案（纯覆盖不重塑，五场景）

①port0 TCP 监听 + 协商交付（沿 nc_delivery_test harness）②keepOpen 二次 accept ③ACL 拒绝分支 ④:s5s EnableBind 驱动 retrySocks5Bind ⑤UDP 监听解析/监听错误路径。

## 验收

- [ ] 五场景或如实记因落地
- [ ] BIND 重绑舞步首获执行
- [ ] go build / go test 全绿
