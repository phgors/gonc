package apps

// :s5s 独立 SOCKS5 服务端的特征化测试（v3 裁剪/重构前的行为基线）。
// 客户端侧用最小 SOCKS5 报文手写实现，经 net.Pipe 与被测服务端对打；
// CONNECT 的目标是本进程内的回环 echo 服务，不依赖真实网络/真实代理/真实 broker。

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/threatexpert/gonc/v4/internal/termout"
	"github.com/threatexpert/gonc/v4/pkg/acl"
	"github.com/threatexpert/gonc/v4/pkg/socks5"
)

func newS5STestConfig() *AppS5SConfig {
	return &AppS5SConfig{
		Logger:        log.New(io.Discard, "", 0),
		EnableSocks5:  true,
		EnableConnect: true,
		EnableUDP:     true,
	}
}

// startS5SOverPipe 在内存管道上启动一个 :s5s 服务端会话，返回客户端侧连接。
func startS5SOverPipe(t *testing.T, cfg *AppS5SConfig) net.Conn {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	go App_s5s_main_withconfig(serverConn, [32]byte{}, cfg, termout.NewProgressStats(), termout.NewProgressStats())
	t.Cleanup(func() { clientConn.Close() })
	return clientConn
}

func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := conn.WriteToUDP(buf[:n], addr); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// --- 测试侧最小 SOCKS5 客户端实现 ---

func s5SendMethodSelection(conn net.Conn, methods ...byte) error {
	req := append([]byte{socks5.SOCKS5_VERSION, byte(len(methods))}, methods...)
	_, err := conn.Write(req)
	return err
}

func s5ReadMethodChoice(conn net.Conn) (byte, error) {
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, err
	}
	if resp[0] != socks5.SOCKS5_VERSION {
		return 0, fmt.Errorf("unexpected SOCKS version in method choice: %d", resp[0])
	}
	return resp[1], nil
}

func s5SendUserPassAuth(conn net.Conn, user, pass string) error {
	buf := []byte{0x01, byte(len(user))}
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	_, err := conn.Write(buf)
	return err
}

func s5ReadAuthStatus(conn net.Conn) (byte, error) {
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, err
	}
	if resp[0] != 0x01 {
		return 0, fmt.Errorf("unexpected auth subnegotiation version: %d", resp[0])
	}
	return resp[1], nil
}

func s5SendRequest(conn net.Conn, cmd byte, host string, port int) error {
	var req []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append([]byte{socks5.SOCKS5_VERSION, cmd, 0x00, socks5.ATYP_IPV4}, v4...)
		} else {
			req = append([]byte{socks5.SOCKS5_VERSION, cmd, 0x00, socks5.ATYP_IPV6}, ip.To16()...)
		}
	} else {
		req = []byte{socks5.SOCKS5_VERSION, cmd, 0x00, socks5.ATYP_DOMAINNAME, byte(len(host))}
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port&0xFF))
	_, err := conn.Write(req)
	return err
}

// s5SendRequestToAddr 向 host:port 目标发送 SOCKS5 请求。
func s5SendRequestToAddr(conn net.Conn, cmd byte, addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return err
	}
	return s5SendRequest(conn, cmd, host, port)
}

func s5ReadReply(conn net.Conn) (rep byte, addr net.IP, port int, err error) {
	var head [4]byte
	if _, err = io.ReadFull(conn, head[:]); err != nil {
		return 0, nil, 0, err
	}
	if head[0] != socks5.SOCKS5_VERSION {
		return 0, nil, 0, fmt.Errorf("unexpected SOCKS version in reply: %d", head[0])
	}
	rep = head[1]
	var addrBytes []byte
	switch head[3] {
	case socks5.ATYP_IPV4:
		addrBytes = make([]byte, 4)
	case socks5.ATYP_IPV6:
		addrBytes = make([]byte, 16)
	case socks5.ATYP_DOMAINNAME:
		var lenByte [1]byte
		if _, err = io.ReadFull(conn, lenByte[:]); err != nil {
			return 0, nil, 0, err
		}
		addrBytes = make([]byte, lenByte[0])
	default:
		return 0, nil, 0, fmt.Errorf("unsupported reply ATYP: %d", head[3])
	}
	if _, err = io.ReadFull(conn, addrBytes); err != nil {
		return 0, nil, 0, err
	}
	var portBytes [2]byte
	if _, err = io.ReadFull(conn, portBytes[:]); err != nil {
		return 0, nil, 0, err
	}
	if head[3] == socks5.ATYP_DOMAINNAME {
		addr = net.ParseIP(string(addrBytes))
	} else {
		addr = net.IP(addrBytes)
	}
	port = int(binary.BigEndian.Uint16(portBytes[:]))
	return rep, addr, port, nil
}

// s5BuildUDPFrame 构造 SOCKS5 UDP 数据报: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA
func s5BuildUDPFrame(host string, port int, payload []byte) []byte {
	ip := net.ParseIP(host).To4()
	frame := []byte{0x00, 0x00, 0x00, socks5.ATYP_IPV4}
	frame = append(frame, ip...)
	frame = append(frame, byte(port>>8), byte(port&0xFF))
	return append(frame, payload...)
}

func s5ParseUDPFrame(buf []byte) (host string, port int, data []byte, err error) {
	if len(buf) < 10 {
		return "", 0, nil, fmt.Errorf("udp frame too short: %d", len(buf))
	}
	off := 4
	switch buf[3] {
	case socks5.ATYP_IPV4:
		host = net.IP(buf[4:8]).String()
		off = 8
	case socks5.ATYP_DOMAINNAME:
		domainLen := int(buf[4])
		host = string(buf[5 : 5+domainLen])
		off = 5 + domainLen
	case socks5.ATYP_IPV6:
		host = net.IP(buf[4:20]).String()
		off = 20
	default:
		return "", 0, nil, fmt.Errorf("unsupported udp frame ATYP: %d", buf[3])
	}
	port = int(buf[off])<<8 | int(buf[off+1])
	return host, port, buf[off+2:], nil
}

func s5ReadWriteRoundtrip(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := conn.Write([]byte(message)); err != nil {
		t.Fatalf("write %q: %v", message, err)
	}
	buf := make([]byte, len(message))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo of %q: %v", message, err)
	}
	if string(buf) != message {
		t.Fatalf("echo = %q, want %q", string(buf), message)
	}
}

// --- 特征化测试 ---

func TestS5S_ConnectNoAuthRoundtrip(t *testing.T) {
	echoAddr := startTCPEcho(t)
	conn := startS5SOverPipe(t, newS5STestConfig())

	if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH); err != nil {
		t.Fatalf("send method selection: %v", err)
	}
	method, err := s5ReadMethodChoice(conn)
	if err != nil {
		t.Fatalf("read method choice: %v", err)
	}
	if method != socks5.AUTH_NO_AUTH {
		t.Fatalf("chosen method = %#x, want NO_AUTH", method)
	}

	host, portStr, _ := net.SplitHostPort(echoAddr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	if err := s5SendRequest(conn, socks5.CMD_CONNECT, host, port); err != nil {
		t.Fatalf("send CONNECT: %v", err)
	}
	rep, _, _, err := s5ReadReply(conn)
	if err != nil {
		t.Fatalf("read CONNECT reply: %v", err)
	}
	if rep != socks5.REP_SUCCEEDED {
		t.Fatalf("CONNECT reply = %#x, want socks5.REP_SUCCEEDED", rep)
	}

	s5ReadWriteRoundtrip(t, conn, "s5s-connect-roundtrip")
}

func TestS5S_UserPasswordAuth(t *testing.T) {
	newServer := func() (net.Conn, string) {
		cfg := newS5STestConfig()
		cfg.Username, cfg.Password = "alice", "secret"
		return startS5SOverPipe(t, cfg), startTCPEcho(t)
	}

	t.Run("correct credentials then CONNECT succeeds", func(t *testing.T) {
		conn, echoAddr := newServer()
		if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH, socks5.AUTH_USERNAME_PASSWORD); err != nil {
			t.Fatalf("send method selection: %v", err)
		}
		method, err := s5ReadMethodChoice(conn)
		if err != nil {
			t.Fatalf("read method choice: %v", err)
		}
		if method != socks5.AUTH_USERNAME_PASSWORD {
			t.Fatalf("chosen method = %#x, want USERNAME_PASSWORD", method)
		}
		if err := s5SendUserPassAuth(conn, "alice", "secret"); err != nil {
			t.Fatalf("send user/pass auth: %v", err)
		}
		status, err := s5ReadAuthStatus(conn)
		if err != nil {
			t.Fatalf("read auth status: %v", err)
		}
		if status != socks5.AUTH_STATUS_SUCCESS {
			t.Fatalf("auth status = %#x, want success", status)
		}
		if err := s5SendRequestToAddr(conn, socks5.CMD_CONNECT, echoAddr); err != nil {
			t.Fatalf("send CONNECT: %v", err)
		}
		rep, _, _, err := s5ReadReply(conn)
		if err != nil {
			t.Fatalf("read CONNECT reply: %v", err)
		}
		if rep != socks5.REP_SUCCEEDED {
			t.Fatalf("CONNECT reply = %#x, want socks5.REP_SUCCEEDED", rep)
		}
		s5ReadWriteRoundtrip(t, conn, "authed-connect")
	})

	t.Run("wrong password fails auth", func(t *testing.T) {
		conn, _ := newServer()
		if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH, socks5.AUTH_USERNAME_PASSWORD); err != nil {
			t.Fatalf("send method selection: %v", err)
		}
		if _, err := s5ReadMethodChoice(conn); err != nil {
			t.Fatalf("read method choice: %v", err)
		}
		if err := s5SendUserPassAuth(conn, "alice", "wrong"); err != nil {
			t.Fatalf("send user/pass auth: %v", err)
		}
		status, err := s5ReadAuthStatus(conn)
		if err != nil {
			t.Fatalf("read auth status: %v", err)
		}
		if status != socks5.AUTH_STATUS_FAILURE {
			t.Fatalf("auth status = %#x, want failure", status)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("server kept the connection open after failed auth")
		}
	})

	t.Run("client without auth method is rejected", func(t *testing.T) {
		conn, _ := newServer()
		if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH); err != nil {
			t.Fatalf("send method selection: %v", err)
		}
		method, err := s5ReadMethodChoice(conn)
		if err != nil {
			t.Fatalf("read method choice: %v", err)
		}
		if method != socks5.AUTH_NO_ACCEPTABLE_METHODS {
			t.Fatalf("chosen method = %#x, want NO_ACCEPTABLE_METHODS", method)
		}
	})
}

func TestS5S_ACLDenyConnect(t *testing.T) {
	denyConnect := func(t *testing.T, denyRule, targetHost string) byte {
		t.Helper()
		echoAddr := startTCPEcho(t)
		aclPath := filepath.Join(t.TempDir(), "deny.conf")
		if err := os.WriteFile(aclPath, []byte("[deny_outbound]\n"+denyRule+"\n"), 0o600); err != nil {
			t.Fatalf("write acl file: %v", err)
		}
		denyACL, err := acl.LoadACL(aclPath)
		if err != nil {
			t.Fatalf("load acl: %v", err)
		}

		cfg := newS5STestConfig()
		cfg.AccessCtrl = denyACL
		conn := startS5SOverPipe(t, cfg)

		if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH); err != nil {
			t.Fatalf("send method selection: %v", err)
		}
		if _, err := s5ReadMethodChoice(conn); err != nil {
			t.Fatalf("read method choice: %v", err)
		}
		target := echoAddr
		if targetHost != "" {
			_, portStr, _ := net.SplitHostPort(echoAddr)
			var port int
			fmt.Sscanf(portStr, "%d", &port)
			target = net.JoinHostPort(targetHost, fmt.Sprintf("%d", port))
		}
		if err := s5SendRequestToAddr(conn, socks5.CMD_CONNECT, target); err != nil {
			t.Fatalf("send CONNECT: %v", err)
		}
		rep, _, _, err := s5ReadReply(conn)
		if err != nil {
			t.Fatalf("read CONNECT reply: %v", err)
		}
		return rep
	}

	t.Run("deny by target IP", func(t *testing.T) {
		if rep := denyConnect(t, "127.0.0.1", ""); rep != socks5.REP_CONNECTION_NOT_ALLOWED {
			t.Fatalf("CONNECT reply = %#x, want socks5.REP_CONNECTION_NOT_ALLOWED", rep)
		}
	})

	t.Run("deny by target domain", func(t *testing.T) {
		// 域名规则在解析之前生效：目标域名命中 deny_outbound 即拒绝，无需 DNS。
		if rep := denyConnect(t, "blocked.invalid", "blocked.invalid"); rep != socks5.REP_CONNECTION_NOT_ALLOWED {
			t.Fatalf("CONNECT reply = %#x, want socks5.REP_CONNECTION_NOT_ALLOWED", rep)
		}
	})
}

func TestS5S_DisabledCommandRejected(t *testing.T) {
	// 默认配置 EnableBind=false：BIND 命令必须收到 COMMAND_NOT_SUPPORTED。
	conn := startS5SOverPipe(t, newS5STestConfig())
	if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH); err != nil {
		t.Fatalf("send method selection: %v", err)
	}
	if _, err := s5ReadMethodChoice(conn); err != nil {
		t.Fatalf("read method choice: %v", err)
	}
	if err := s5SendRequest(conn, socks5.CMD_BIND, "127.0.0.1", 0); err != nil {
		t.Fatalf("send BIND: %v", err)
	}
	rep, _, _, err := s5ReadReply(conn)
	if err != nil {
		t.Fatalf("read BIND reply: %v", err)
	}
	if rep != socks5.REP_COMMAND_NOT_SUPPORTED {
		t.Fatalf("BIND reply = %#x, want socks5.REP_COMMAND_NOT_SUPPORTED", rep)
	}
}

func TestS5S_UDPAssociateEcho(t *testing.T) {
	udpEcho := startUDPEcho(t)
	conn := startS5SOverPipe(t, newS5STestConfig())

	if err := s5SendMethodSelection(conn, socks5.AUTH_NO_AUTH); err != nil {
		t.Fatalf("send method selection: %v", err)
	}
	if _, err := s5ReadMethodChoice(conn); err != nil {
		t.Fatalf("read method choice: %v", err)
	}
	if err := s5SendRequest(conn, socks5.CMD_UDP_ASSOCIATE, "0.0.0.0", 0); err != nil {
		t.Fatalf("send UDP ASSOCIATE: %v", err)
	}
	rep, _, bindPort, err := s5ReadReply(conn)
	if err != nil {
		t.Fatalf("read UDP ASSOCIATE reply: %v", err)
	}
	if rep != socks5.REP_SUCCEEDED {
		t.Fatalf("UDP ASSOCIATE reply = %#x, want socks5.REP_SUCCEEDED", rep)
	}

	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: bindPort})
	if err != nil {
		t.Fatalf("dial udp bind port: %v", err)
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("s5s-udp-echo-payload")
	if _, err := udpConn.Write(s5BuildUDPFrame("127.0.0.1", udpEcho.Port, payload)); err != nil {
		t.Fatalf("send udp frame: %v", err)
	}

	respBuf := make([]byte, 65535)
	n, err := udpConn.Read(respBuf)
	if err != nil {
		t.Fatalf("read udp frame response: %v", err)
	}
	srcHost, srcPort, data, err := s5ParseUDPFrame(respBuf[:n])
	if err != nil {
		t.Fatalf("parse udp frame: %v", err)
	}
	if srcHost != "127.0.0.1" || srcPort != udpEcho.Port {
		t.Fatalf("response source = %s:%d, want echo server %s:%d", srcHost, srcPort, "127.0.0.1", udpEcho.Port)
	}
	if string(data) != string(payload) {
		t.Fatalf("udp payload = %q, want %q", string(data), string(payload))
	}
}
