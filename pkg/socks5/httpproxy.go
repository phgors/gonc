package socks5

// HTTP 代理侧原语：代理握手（Basic Proxy-Authorization 鉴权）与逐跳
// 头部清理。上游是 pkg 内 SOCKS5/HTTP 分流入口（ServeProxyOnTunnel）与
// internal/apps 的 :s5s HTTP 入口；下游是标准库 net/http；不变量：凭据
// 不匹配必须回 407 挑战（与 v3 行为一致），逐跳头部清单全仓单一来源。

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/threatexpert/gonc/v4/pkg/netx"
)

// HandleHTTPProxyHandShake 读取并鉴权 HTTP 代理请求（Basic
// Proxy-Authorization，凭据不匹配回 407）。
func HandleHTTPProxyHandShake(conn *netx.BufferedConn, username, password string) (*http.Request, error) {
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))

	// 读取 HTTP 请求
	req, err := http.ReadRequest(conn.Reader)
	if err != nil {
		return nil, fmt.Errorf("read http request error: %w", err)
	}

	// 清除握手阶段的超时设置
	conn.SetReadDeadline(time.Time{})

	requiredAuth := ""
	if len(username) > 0 || len(password) > 0 {
		requiredAuth = fmt.Sprintf("%s:%s", username, password)
	}
	authField := req.Header.Get("Proxy-Authorization")
	if len(authField) == 0 {
		authField = req.Header.Get("Authorization")
	}
	if len(requiredAuth) > 0 {
		authOK := false
		if strings.HasPrefix(authField, "Basic ") {
			// 解码 base64 编码的凭据
			encodedCredentials := strings.TrimPrefix(authField, "Basic ")
			encodedCredentials = strings.TrimSpace(encodedCredentials)
			decodedCredentials, err := base64.StdEncoding.DecodeString(encodedCredentials)
			if err != nil {
				return nil, fmt.Errorf("failed to decode Proxy-Authorization header: %v", err)
			}
			if string(decodedCredentials) == requiredAuth {
				authOK = true
			}
		}

		if !authOK {
			// 凭据不匹配，回 407 并附带 Basic 挑战
			resp := &http.Response{
				StatusCode: http.StatusProxyAuthRequired,
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			resp.Header.Set("Proxy-Authenticate", `Basic realm="Restricted"`)
			resp.Write(conn)
			return nil, fmt.Errorf("proxy authentication failed for %s", conn.RemoteAddr())
		}
	}
	return req, nil
}

// DelHopHeaders 删除逐跳头部，避免代理转发时协议混乱（全仓单一来源）。
func DelHopHeaders(header http.Header) {
	hopHeaders := []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
		"Proxy-Connection",
	}
	for _, h := range hopHeaders {
		header.Del(h)
	}
}
