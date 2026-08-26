package p2p_test

// 库使用示例（godoc 示例，随测试编译、不随测试运行——真网络形态）：
// 覆盖四个最常见用法——最小拨号、常驻监听、单发接纳、中继与日志器注入。
// 与 docs/p2p-library.md 使用指南同构；可运行的双端 demo 见
// examples/echo（go run ./examples/echo -listen -key …）。

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/threatexpert/gonc/v3/p2p"
)

// ExampleDial 呼叫侧最小形态：密钥与 salt 必填（双方约定一致），
// 一步拿到协商完毕、可直接读写的连接。
func ExampleDial() {
	conn, err := p2p.Dial(context.Background(), p2p.Options{
		Network:    "tcp",
		SessionKey: "双方约定的会话密钥",
		Salt:       "双方约定的会合 salt",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("hello\n")) // 返回前已完成安全协商，可直接读写
}

// ExampleListen 等待侧常驻形态：循环 Accept，每条接入连接独立服务
// （同一密钥的对端均可会合，并发上限见 Options.MaxInFlight）。
func ExampleListen() {
	ln, err := p2p.Listen(context.Background(), p2p.Options{
		Network:    "tcp",
		SessionKey: "双方约定的会话密钥",
		Salt:       "双方约定的会合 salt",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return // ctx 取消或 Close 后
		}
		go func(c *p2p.Conn) {
			defer c.Close()
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Write([]byte("echo:" + line))
		}(conn)
	}
}

// ExampleListen_singleAdmission 单发接纳：宿主 Accept 一次后自行 Close，
// 已交付连接不随 Listener 关闭（net.Listener 的习惯语义，库不做隐式魔法）。
func ExampleListen_singleAdmission() {
	ln, err := p2p.Listen(context.Background(), p2p.Options{
		SessionKey: "双方约定的会话密钥",
		Salt:       "双方约定的会合 salt",
	})
	if err != nil {
		log.Fatal(err)
	}
	conn, err := ln.Accept() // 阻塞至首个对端接入
	if err != nil {
		log.Fatal(err)
	}
	ln.Close()         // 单发：宿主显式收摊
	defer conn.Close() // 连接生命周期归宿主
	conn.Write([]byte("hi\n"))
}

// ExampleDial_relayFallback 中继回退与日志注入：实现 RelayDialer（库不
// 感知具体中继协议，SOCKS5/TURN 在同一道缝下等价），直穿可用则不用中继
// （未用即关）；诊断日志器经 Options.Logger 注入——库经其 writer 输出
// 带子系统标签的日志行，时间戳等行装饰由注入侧提供。
func ExampleDial_relayFallback() {
	conn, err := p2p.Dial(context.Background(), p2p.Options{
		SessionKey:      "双方约定的会话密钥",
		Salt:            "双方约定的会合 salt",
		WaitTopicPrefix: "nat-exchange-wait/",
		Logger:          log.New(os.Stderr, "[demo] ", log.LstdFlags|log.Lmsgprefix),
		RelayDialer:     myDemoRelay{}, // 库不感知具体中继协议
		RelayFallback:   true,          // 先直连探测后中继探测，直穿可用则不用中继
	})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintln(conn, "via direct or relay")
}

// myDemoRelay 示例用中继拨号器占位：回一条本机 UDP 通道演示缝的形状，
// 真实现见 gonc 侧的 SOCKS5 适配器（relay_adapter.go）。
type myDemoRelay struct{}

// DialPacketConn 经中继建一条包传输通道（须支持 deadline 族方法）。
func (myDemoRelay) DialPacketConn(ctx context.Context) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}
