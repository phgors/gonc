---
status: accepted
---

# 内置应用注册表退役：直函数分发

v3 迁移期（9f2dbd5）引入的内置应用注册表（`BuiltinApp` + `registerBuiltinApp`/`lookupBuiltinApp`/`spawnBuiltinApp`）是曳光弹阶段的桥接物，git 原话「注册表收敛为连接分发，桥接验证绿后即删」。验证早已全绿，而表内自始至终只有 `:mux`/`:s5s` 两席，注册与查找全部发生在同一个包（apps）内——这是只有一个 adapter 的假想 seam：理解「`--link` 之后发生什么」要经 字符串查表 → init 闭包 → 类型断言回具体配置 的 4 跳，registry_test 用假应用（`:fake`）守护的「新增应用零改调度」扩展点没有任何第三席注册者。

现予退役：`AppNetcatConfig.runApp` 由席位指针改为分发函数 `runAppSpawn`（`spawnMuxApp`/`spawnS5SApp` 直函数引用），`spawnBuiltinApp` 收编进 nc.go 只做替身 IO 建立与启动；registry.go 与 registry_test.go 删除。s5sSpec 中间镜像层（「与旧旗标解析共用」的前提已随 ADR-0005 死亡）、`App_Netcat_main_withconfig`/`RunParsed` 双层入口、cli 的 `configOptions` 二层映射（对齐 socks5/nat-check 的 RunE 内联风格）与 `runConfigured` 的 cmd 死参数一并随本裁决退役。

## Considered Options

- 保留注册表作为「第三席内置应用（如 :dns）」的扩展点——否决：无任何路线图证据，且扩展成本并未因表而降（新增应用仍需专属文件 + 构造器接线 + 分发函数，工作量与直函数分发相同）。
- 仅删除 registry.go、保留 Spawn 闭包形状——否决：闭包 + 类型断言正是 4 跳中的两跳。

## Consequences

- ADR-0001「将来恢复任一被裁功能，在新注册表架构下按一个文件 + 一行注册加回」的恢复机制描述随本 ADR 失效：恢复路径改为「一个文件 + 构造器接线 + 一个分发函数」，工作量相当。
- 「--link 之后发生什么」从跨 4 跳收敛为单文件可读（constructors.go 直指 spawnMuxApp）。
- `runAppConfig any` 与分发函数内的类型断言保留（构造器与分发同包、编译器外无第二写者），待未来出现第二个真实消费者再议类型化。
