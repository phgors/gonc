# 01 — CLI 旗标直接绑定，翻译层与旧参数管线退役

**What to build:** cli 四个子命令（p2p / socks5 server / socks5 client / nat-check）旗标直接绑进选项结构体；apps 暴露 `NewP2PConfig` / `NewSocks5ServerConfig` / `NewSocks5ClientConfig` / `NewNatCheckConfig` 结构化构造器，收编全部派生逻辑（keep-open 推导、`determineNetworkAndAddress` 的网络与密码套件决策、`conflictCheck`、mux 二进制 IO 预置）。`runViaLegacyArgs`、各 `*LegacyArgs` 导出函数、`quoteLegacyValue`、`s5sArgs`、`AppNetcatConfigByArgs`、`-e` 载荷解析、`RunNetcat`/`RunNetcatWithOptionsE`/`PrepareNetcatConfigWithOptions`/`RunOptions` 库入口面、`s5s.go` 内 `:s5c` 嵌套参数串递归解析全部退役。**不碰** mux L;R 配置串（`s5://…;none`，与对端协商的领域配置格式）。决策记录见 ADR-0005。

**Blocked by:** 无（v3-restructure 已收尾）

**Status:** done

- [x] cli 直接绑定，翻译函数与 `runViaLegacyArgs` 删除
- [x] 四个构造器落地，派生逻辑从旗标解析搬进构造器并有表驱动测试
- [x] 旧入口面全退役：含 `:s5c` 嵌套组合结构化、apps 测试 ~30 处调用点迁移
- [x] 红线：`help_groups_test` 与 apps 特征化测试不修改断言全绿；迁移期一次性反射桥接验证，绿后即删
- [x] mux L;R 配置串与对端协商行为不变
- [x] `go test ./...` 全绿

实施顺序（单票三提交）：nat-check → socks5 → p2p，派生逻辑密度递增，每步全绿。

## Comments

实施按单票五提交落地（13b7d72 nat-check → 74fcbf9 socks5 → 9f2dbd5 p2p 与全量退役 → 6b9a552 评审修正 → 勾选收尾）。桥接验证覆盖 nat-check 5、socks5 server 11、socks5 client 5、p2p 28 组旗标组合，逐字段等价全绿后删除；p2p 部分因与退役同提交，评审后在 74fcbf9 的临时工作树中复跑验证（28/28 绿）留证。评审修正两处行为面：`--stun ""`/`--broker ""` 显式置空语义以 `*string` 恢复（空指针=默认清单、空串=显式空清单）；p2p 帮助示例键名复原。
