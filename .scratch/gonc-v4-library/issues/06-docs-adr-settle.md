# 06 — 文档与 ADR 收尾

**What to build:** v4 落地后的文档收口：`docs/architecture.md` 包职责地图与分层依赖图更新为 v4 布局（pkg/* 公共层 + internal 编排层）；`docs/v4-library.md` 按落地结果修订（示例对齐最终 API 名）；`mkdocs.yml` 导航收录 v4 库化文档与 pkg API 指南；`docs/adr/0006` 状态从 proposed 置 accepted 并补实施结果一句话；README 增加"作为库使用"小节（go get /v4 + 指向示例）。

**Blocked by:** 05

**Status:** ready-for-agent

- [ ] architecture.md 升 v4（包地图/依赖图/两条核心链路的包名引用）
- [ ] mkdocs.yml 导航补齐（v4 库化、库使用指南）
- [ ] ADR-0006 置 accepted
- [ ] README"作为库使用"小节
