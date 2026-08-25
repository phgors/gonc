# 03 旗标与 --local 禁固定端口

Status: ready-for-agent
Blocked by: （无，可先行；旗标默认值不改变行为）

## 任务

- p2p 子命令新增 `--linkagent-concurrency`（rendezvous 组，默认 16）→ P2POptions → 接纳器容量。
- P2P 路径 --local 只接受纯 ip：ip:port 报错（提示并行接纳下固定端口不支持）；nat-check 线不动。P2P 侧 ip-only 校验（不走 splitLocalBind 的 ip:port 强制形态）；EasyP2PMPOptions.Bind 拿 ip-only 时按 ip:0 交 STUN。
- 文档同步 docs/guide/p2p.md、docs/migrate-v3.md。

## 验收

- ip:port 拒绝用例、ip-only 正通用例。
