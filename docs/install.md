# 安装指南

## Go Install（推荐）

```bash
go install github.com/threatexpert/gonc/v3/cmd/gonc@latest
$HOME/go/bin/gonc
```

需要 Go 1.24+。注意 v3 的安装目标是 `…/v3/cmd/gonc`。

## 预编译二进制

从 [GitHub Releases](https://github.com/threatexpert/gonc/releases) 或 [gonc.cc](https://www.gonc.cc/) 选择对应系统与 CPU 架构：

| 系统 | 架构 |
| --- | --- |
| Windows | amd64 / arm64 / 386 |
| Linux | amd64 / 386 / arm64 / armv5 / armv7 / armv7hf |
| macOS | amd64 / arm64 |

## Win7 {#win7}

Win7（及 Server 2008 R2）需要 legacy Go 工具链构建的 386 版本，Release 页面提供 `gonc_386.exe`。本地构建：

```bat
git clone https://github.com/threatexpert/gonc
cd gonc
build-for-win7.bat
```

脚本要求 [go-legacy-win7](https://github.com/thongtech/go-legacy-win7) 工具链位于 `C:\go\go-legacy-win7`，产物为 `bin\gonc_386.exe`。

## 源码构建

```bash
git clone https://github.com/threatexpert/gonc
cd gonc
./build-local.sh   # 产出当前平台的 gonc
```

## 验证

```bash
gonc --help
gonc nat-check
```

`--help` 即是完整说明书：三个子命令（`p2p`、`socks5 server|client`、`nat-check`），旗标按用途分组。
