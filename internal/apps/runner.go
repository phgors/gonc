package apps

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/threatexpert/gonc/v3/internal/easyp2p"
)

type RunOptions struct {
	P2PWithLANMode bool
}

// RunNetcat runs the gonc engine from library callers without going through
// main() or os.Args.
func RunNetcat(ctx context.Context, console net.Conn, logWriter io.Writer, args []string) int {
	return RunNetcatWithOptions(ctx, console, logWriter, args, RunOptions{})
}

func RunNetcatWithOptions(ctx context.Context, console net.Conn, logWriter io.Writer, args []string, options RunOptions) int {
	if logWriter == nil {
		logWriter = io.Discard
	}
	code, err := RunNetcatWithOptionsE(ctx, console, logWriter, args, options)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		if _, ok := AppExitCode(err); !ok {
			fmt.Fprintf(logWriter, "Error running gonc: %v\n", err)
		}
	}
	return code
}

func RunNetcatWithOptionsE(ctx context.Context, console net.Conn, logWriter io.Writer, args []string, options RunOptions) (int, error) {
	if console == nil {
		console = discardConn{}
	}

	config, err := PrepareNetcatConfigWithOptions(ctx, logWriter, args, options)
	if err != nil {
		if code, ok := AppExitCode(err); ok {
			return code, err
		}
		return 1, err
	}

	return RunPreparedNetcat(console, config), nil
}

func PrepareNetcatConfigWithOptions(ctx context.Context, logWriter io.Writer, args []string, options RunOptions) (*AppNetcatConfig, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if logWriter == nil {
		logWriter = io.Discard
	}

	config, err := AppNetcatConfigByArgs(logWriter, "gonc", args)
	if err != nil {
		return nil, err
	}
	// 调用方提供的 ctx 同样携带本会话的设置（覆盖解析期的 Background ctx）。
	config.ctx = easyp2p.WithSessionSettings(ctx, config.p2pSettings())
	config.ConsoleMode = false
	if options.P2PWithLANMode && config.useLAN {
		return nil, fmt.Errorf("error preparing P2P with LAN mode: -lan selects LAN-only mode")
	}
	config.p2pWithLanMode = options.P2PWithLANMode

	return config, nil
}

func RunPreparedNetcat(console net.Conn, config *AppNetcatConfig) int {
	if console == nil {
		console = discardConn{}
	}
	return App_Netcat_main_withconfig(console, config)
}

type discardConn struct{}

func (discardConn) Read(p []byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)        { return len(p), nil }
func (discardConn) Close() error                       { return nil }
func (discardConn) LocalAddr() net.Addr                { return dummyAddr("library") }
func (discardConn) RemoteAddr() net.Addr               { return dummyAddr("library") }
func (discardConn) SetDeadline(t time.Time) error      { return nil }
func (discardConn) SetReadDeadline(t time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(t time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return string(d) }
func (d dummyAddr) String() string  { return string(d) }
