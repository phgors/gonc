# 18 — 文档重写与发布收尾

**What to build:** mkdocs 文档站按新命令树全量重写（p2p/socks5/nat-check 命令页、链路隧道与 linkagent 指南、中继回退说明），不残留任何已裁功能的描述；拖拽脚本更新；Win7 构建验证；新旧命令迁移映射表随发布说明定稿。

**Blocked by:** 13 — misc 分拆与 stdio 适配退役；17 — 候选规划器纯函数

**Status:** done

- [x] 文档站只描述新命令树，无已裁功能残留（仅迁移表按定义列举旧命令）
- [x] 拖拽脚本/下载页/发布说明与新版一致（拖拽脚本先前已是新 CLI；release 正文挂载 docs/migrate-v3.md；构建脚本 -ldflags 位置修复）
- [x] Win7 目标构建产出可运行二进制（人工验证：build-for-win7.bat 产出 PE32 i386 / Windows 6.01 的 gonc_386.exe，--help 与 nat-check 输出正确）
- [x] 发布说明含完整新旧命令映射表（docs/migrate-v3.md 为定稿）
