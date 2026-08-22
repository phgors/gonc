# 01 — internal/cli 注释

**What to build:** cli 包补全注释：socks5/nat-check 选项结构体字段行内注释对齐 p2p.go 风格，newSocks5ServerCommand / newSocks5ClientCommand / newNatCheckCommand 补 godoc，runConfigured 补退出码约定，flagGroup 补一行说明。工作区已开工的 p2pOptions 字段注释并入本批。测试文件（cli_test.go / help_groups_test.go）已有场景意图注释，不动。

**Blocked by:** 无

**Status:** done

- [x] 三个 new*Command 构造器 godoc 补齐
- [x] socks5ServerOptions / socks5ClientOptions / natCheckOptions 字段行内注释
- [x] runConfigured 退出码约定（AppExitError 包装 → Execute 解包）
- [x] go build ./... + go test ./... 全绿

## Comments

cli 包基线比预估好：cli.go/p2p.go 已基本覆盖（p2pOptions 字段注释为用户手工开工、本批并入），实际缺口集中在 socks5/nat-check 的选项字段与三个 new*Command 构造器。测试文件已有到位的场景意图注释，未动。
