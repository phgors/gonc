# 12 · 收尾微项：透传删除 + 重入契约入册

Status: done
Blocked by: 11

## 问题

- `openMuxStream` 是 `session.OpenStream()` 的纯一行透传（单调用方，deletion test 通过——删除零知识损失）。
- `DoNegotiationContext` 的重入契约（rawconn 可传先前的 `*NegotiatedConn`、已具层栈时不重复叠加底层包装）只活在 `isWrappered` 分支代码里，godoc 无一字——socks5client 二次叠加依赖此隐式契约（探索报告 FP5 边缘项）。
- concepts.md 会合词条核查：信令词条已含「一侧等待、一侧发起的会合形态」语境，无需另立（CONTEXT.md 专条与用户文档语境各有分工）。

## 方案（已裁定）

- `openMuxStream` 删除，调用点直书 `session.OpenStream()`。
- `DoNegotiationContext` godoc 增「重入契约」段（指出消费场景与不重复叠加的语义）。

## 验收

- [x] openMuxStream 消亡，mux.go 调用点直连 smux
- [x] 重入契约入册 godoc（重入形态、connStack 非空时底层包装不重复叠加）
- [x] go build / go test 全绿（400 测试）
