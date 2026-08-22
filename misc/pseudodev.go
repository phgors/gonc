package misc

import (
	"io"
	"net"
	"os"
	"os/exec"
	"time"
)

///

type DummyAddr string

func (d DummyAddr) Network() string { return string(d) }
func (d DummyAddr) String() string  { return string(d) }

type ConsoleIO struct{}

func (s *ConsoleIO) Read(p []byte) (int, error)         { return os.Stdin.Read(p) }
func (s *ConsoleIO) Write(p []byte) (int, error)        { return os.Stdout.Write(p) }
func (s *ConsoleIO) Close() error                       { return nil }
func (s *ConsoleIO) LocalAddr() net.Addr                { return DummyAddr("stdio") }
func (s *ConsoleIO) RemoteAddr() net.Addr               { return DummyAddr("stdio") }
func (s *ConsoleIO) SetDeadline(t time.Time) error      { return nil }
func (s *ConsoleIO) SetReadDeadline(t time.Time) error  { return nil }
func (s *ConsoleIO) SetWriteDeadline(t time.Time) error { return nil }

// PtyProcess 统一了不同平台下进程控制的接口
type PtyProcess interface {
	Wait() error
	Kill() error
	GetProcess() *os.Process
}

// StdProcess 包装标准库的 *exec.Cmd，用于 Linux 或普通 Pipe 模式
type ResizablePty interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
}

type StdProcess struct {
	*exec.Cmd
}

func (s *StdProcess) Kill() error {
	if s.Process != nil {
		return s.Process.Kill()
	}
	return nil
}

func (s *StdProcess) GetProcess() *os.Process {
	return s.Process
}
