---
status: accepted
---

# CLI 旗标直接绑定，翻译层与旧参数管线退役

cobra 化（批次③）采用曳光弹策略：子命令旗标经 pflag 解析后翻译回旧 stdlib 旗标串，由 `apps.AppNetcatConfigByArgs`（百余旗标）二次解析并组装配置。代价：旗标双份定义（cli 选项结构 + apps 配置字段）、值经 `quoteLegacyValue` 转义后往返两层解析、组装逻辑（keep-open 推导、网络/密码套件决策、冲突检查）沉在旗标解析器内部不可单测。v3 旗标面已冻结，一次性把组装权搬进 apps 结构化构造器（`NewP2PConfig`/`NewSocks5ServerConfig`/`NewSocks5ClientConfig`/`NewNatCheckConfig`）：cli 只做绑定与调用；翻译函数、旧参数入口、`-e` 载荷串、RunNetcat 库入口面（internal/ 墙下已无生产消费者）、`:s5c` 嵌套参数串递归解析随之退役。mux L;R 配置串（`s5://…;none`）是与对端协商的领域配置格式，不属于 CLI 面，保持不动。

## Considered Options

- 保留翻译层、仅以 ADR 记录决策与触发条件——否决：选择彻底收敛，双份定义与字符串往返一并清除。
- cli 层自持组装逻辑、直接填配置字段——否决：组装是应用语义不是 CLI 语义，cli 保持薄；构造器归 apps。

## Consequences

- 钉翻译映射的等价性测试（`p2p_equiv_test`/`subcmd_equiv_test` 及各 `*LegacyArgs` 输出断言）随之退役；新护航为三件套——帮助输出红线（`help_groups_test` 不改断言全绿）、apps 特征化测试不改断言全绿、构造器派生逻辑表驱动单测。
- 派生逻辑从旗标 handler 暗处搬到构造器明处，成为可表驱动测试的纯输入输出。
- 迁移期允许一次性反射桥接验证（同参数下新旧两路产出的配置逐字段比对），绿后即删，不留库内。
- apps 侧约 30 处经旧参数入口的测试调用点迁移到构造器。
