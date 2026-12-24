package vault

// What safe prints on standard output is read by scripts, and the SOCKS5
// server inside it logs to standard output unless it is told otherwise.

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func TestSOCKS5FailuresAreLoggedToStderr(t *testing.T) {
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	oldStdout, oldStderr := os.Stdout, os.Stderr
	t.Cleanup(func() {
		os.Stdout, os.Stderr = oldStdout, oldStderr
		_ = stdoutR.Close()
		_ = stderrR.Close()
	})
	os.Stdout, os.Stderr = stdoutW, stderrW

	addr, closer, err := StartSOCKS5Server(func(string, string) (net.Conn, error) {
		return nil, errors.New("nobody is home")
	})
	os.Stdout, os.Stderr = oldStdout, oldStderr
	if err != nil {
		t.Fatalf("start the SOCKS5 server: %v", err)
	}
	t.Cleanup(func() { _ = closer() })

	dialer, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		t.Fatalf("SOCKS5 dialer: %v", err)
	}
	if conn, derr := dialer.Dial("tcp", "127.0.0.1:1"); derr == nil {
		_ = conn.Close()
		t.Fatal("a dial that fails on the far side succeeded")
	}

	//The line is written after the client has been answered, so wait for it
	// to arrive on one of the two before looking at the other.
	arrived := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := stderrR.Read(buf)
		arrived <- string(buf[:n])
	}()
	select {
	case line := <-arrived:
		if !strings.Contains(line, "nobody is home") {
			t.Errorf("stderr = %q, want the reason the dial failed", line)
		}
	case <-time.After(5 * time.Second):
		t.Error("nothing was logged to stderr")
	}

	_ = stdoutW.Close()
	_ = stderrW.Close()
	out, err := io.ReadAll(stdoutR)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("logged to stdout: %q", out)
	}
}
