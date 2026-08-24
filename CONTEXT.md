# gonc

具备 NAT 穿透的点对点连接与 SOCKS5 组网工具：以会话密钥相认的双方直连（必要时中继），并在其上承载隧道化的 SOCKS5 代理。

## Language

**P2P 会话（P2P session）**:
两台主机经信令交换地址、穿透 NAT 建立的加密直连会话，由双方共知的会话密钥标识。
_Avoid_: 打洞连接、点对点连接（口语可以，书面统一叫 P2P 会话）

**会话密钥（session key）**:
双方约定的口令，既是身份凭证，也派生信令主题的标识。
_Avoid_: 密码、口令（语境里统称会话密钥）

**信令（signaling）**:
P2P 建立前双方交换地址与角色信息的中介通道（MQTT broker 集群）。
_Avoid_: MQTT（那是当前 adapter，不是概念本身）

**同网路由（same-LAN routing）**:
信令流程内检测两端同网段时直拨私网地址的路径选择，免去公网映射绕行。
_Avoid_: LAN 发现（已退役的组播发现机制）、局域网直连

**会合（rendezvous）**:
P2P 会话建立前，等待端与呼叫端经信令互换 salt 与套件意向（cs）的先行阶段（`--wait`/`--hello` 形态）。
_Avoid_: 握手（那是安全协商的步骤）、等待模式

**中继回退（relay fallback）**:
穿透失败后经预先配置的 SOCKS5 代理（`--relay-fallback`）转发流量的备用通道。
_Avoid_: 备用代理、代理模式（专指 P2P 失败后的转发）

**链路隧道（link tunnel）**:
在 P2P 会话之上为本地提供 SOCKS5 入口的隧道形态。
_Avoid_: 端口映射、转发模式

**linkagent**:
链路隧道的常驻端形态：协商好的连接上接受多路复用流，供对端作为出口使用。
_Avoid_: 代理服务端、tunnel server

**mux（多路复用）**:
把一条加密连接切分为多条独立流的会话层（smux）。
_Avoid_: yamux（已裁剪的双引擎之一）

**NAT 检测（nat-check）**:
用 STUN 探测各网络出口的公网映射与 NAT 类型的独立子命令，不建立会话。
_Avoid_: STUN 查询（那是它的实现手段）

**安全协商（negotiation）**:
连接建立后协商加密层（TLS/DTLS/ss/dss，可叠 KCP）并对外呈现为一条普通连接的过程。
_Avoid_: 握手（握手只是协商的一个步骤）
