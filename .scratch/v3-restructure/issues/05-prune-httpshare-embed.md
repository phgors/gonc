# 05 — 裁剪：HTTP 文件共享与嵌入层

**What to build:** HTTP 文件共享整族（独立包、`:httpserver` 内置应用、隧道内 httpserver/httpclient 模式、`-http-download` 下载模块）与 GUI/移动端嵌入层两个整包删除。库门面只保留纯会话 API，文件源/进度注入类嵌入接口随之消失。

**Blocked by:** 03 — 裁剪：远程 shell、透明代理与端口转发

**Status:** ready-for-agent

- [ ] 文件共享包、内置应用、隧道模式、下载模块删除
- [ ] 嵌入层两包（GUI/移动端绑定）删除
- [ ] 库门面不再暴露文件源与 GUI 进度注入 API
- [ ] 构建与全量测试绿
