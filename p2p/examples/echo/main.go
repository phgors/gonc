// Command echo 是 p2p 库的可运行双端示例：同一二进制两种角色——
//
//	等待侧（常驻回显）：go run ./examples/echo -listen -key demo-key
//	呼叫侧（逐行发送）：echo hello | go run ./examples/echo -key demo-key
//
// 等待侧经 p2p.Listen 常驻接纳、每条连接逐行回显；呼叫侧经 p2p.Dial
// 拿到就绪连接后把 stdin 逐行发出并打印回显。默认使用库的中立公共
// 信令/STUN 清单（需联网），可用 -stun 覆盖；密钥与 salt 双方一致才会合。
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v3/p2p"
)

func main() {
	var (
		listen  = flag.Bool("listen", false, "等待侧（常驻回显）；缺省为呼叫侧")
		key     = flag.String("key", "", "会话密钥（必填，双方约定一致）")
		salt    = flag.String("salt", "p2p-echo-demo", "会合 salt（双方一致）")
		prefix  = flag.String("prefix", "nat-exchange-wait/", "会合主题前缀（双方一致）")
		network = flag.String("network", "tcp", "传输网络：tcp 或 udp")
		stun    = flag.String("stun", "", "逗号分隔 STUN 清单（缺省用库默认）")
	)
	flag.Parse()
	if strings.TrimSpace(*key) == "" {
		log.Fatal("echo: -key 必填（双方约定同一密钥）")
	}

	// 服务器清单经每会话设置注入（可覆盖 STUN；broker 用库默认），
	// ctx 携带设置进入库内。
	settings := p2p.DefaultSessionSettings()
	if *stun != "" {
		settings.STUNServers = strings.Split(*stun, ",")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx = p2p.WithSessionSettings(ctx, settings)

	opts := p2p.Options{
		Network:         *network,
		SessionKey:      *key,
		Salt:            *salt,
		WaitTopicPrefix: *prefix,
		Logger:          log.New(os.Stderr, "[echo] ", log.LstdFlags|log.Lmsgprefix),
	}

	if *listen {
		runEchoListener(ctx, opts)
		return
	}
	runEchoDialer(ctx, opts)
}

// runEchoListener 等待侧：常驻 Accept，每条连接一个回显 goroutine，
// Ctrl-C 退出（Accept 返回错误）。
func runEchoListener(ctx context.Context, opts p2p.Options) {
	ln, err := p2p.Listen(ctx, opts)
	if err != nil {
		log.Fatalf("echo: listen: %v", err)
	}
	defer ln.Close()
	log.Printf("listening for peers (salt=%s, network=%s); Ctrl-C 退出", opts.Salt, opts.Network)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go echoLines(conn)
	}
}

// runEchoDialer 呼叫侧：拨通后把 stdin 逐行发出、打印回显。
func runEchoDialer(ctx context.Context, opts p2p.Options) {
	conn, err := p2p.Dial(ctx, opts)
	if err != nil {
		log.Fatalf("echo: dial: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(os.Stderr, "connected to %s (tid %s)；逐行输入，Ctrl-D 退出\n",
		conn.RemoteAddr(), conn.ShortTid())

	sc := bufio.NewScanner(os.Stdin)
	reader := bufio.NewReader(conn)
	for sc.Scan() {
		conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprintln(conn, sc.Text()); err != nil {
			log.Fatalf("echo: send: %v", err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			log.Fatalf("echo: recv: %v", err)
		}
		fmt.Printf("echo> %s", line)
	}
}

// echoLines 单条连接的回显循环（读一行 → 回一行）。
func echoLines(c *p2p.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Minute))
	reader := bufio.NewReader(c)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		log.Printf("收到: %s\n", line)
		if _, err := c.Write([]byte(line)); err != nil {
			return
		}
	}
}
