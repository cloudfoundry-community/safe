package vault

// A host that accepts the connection and then says nothing -- a stuck sshd, a
// load balancer with nothing behind it -- used to hold every safe command
// forever, because the timeout covered the connection and not what followed.

import (
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func handshakeConfig(t *testing.T, timeout time.Duration, check ssh.HostKeyCallback) *ssh.ClientConfig {
	t.Helper()
	signer, _ := makeSSHKeyPair(t)
	return &ssh.ClientConfig{
		User:            "someone",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: check,
		Timeout:         timeout,
	}
}

func acceptAnyHostKey(string, net.Addr, ssh.PublicKey) error { return nil }

func TestSSHHandshakeGivesUpOnAHostThatSaysNothing(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	hungUp := make(chan struct{})
	go func() {
		conn, aerr := listener.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(io.Discard, conn)
		close(hungUp)
	}()

	result := make(chan error, 1)
	config := handshakeConfig(t, 200*time.Millisecond, acceptAnyHostKey)
	go func() {
		client, derr := dialSSH(listener.Addr().String(), config)
		if derr == nil {
			_ = client.Close()
		}
		result <- derr
	}()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a handshake nobody answered succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting on a host that says nothing")
	}
	select {
	case <-hungUp:
	case <-time.After(10 * time.Second):
		t.Error("the connection was left open")
	}
}

// The question about an unknown host key is asked in the middle of the
// handshake, and reading a fingerprint takes as long as it takes.
func TestSSHHandshakeWaitsForAnAnswerAboutTheHostKey(t *testing.T) {
	t.Parallel()
	addr, _ := startFakeSSHServer(t)
	const timeout = 300 * time.Millisecond
	client, err := dialSSH(addr, handshakeConfig(t, timeout, func(string, net.Addr, ssh.PublicKey) error {
		time.Sleep(3 * timeout)
		return nil
	}))
	if err != nil {
		t.Fatalf("an answer that took longer than the timeout lost the connection: %v", err)
	}
	_ = client.Close()
}

// rotatingHostKey is a host key that is replaced while the server runs.
type rotatingHostKey struct {
	ssh.Signer
	next    ssh.Signer
	rotated atomic.Bool
}

func (r *rotatingHostKey) current() ssh.Signer {
	if r.rotated.Load() {
		return r.next
	}
	return r.Signer
}

func (r *rotatingHostKey) PublicKey() ssh.PublicKey { return r.current().PublicKey() }

func (r *rotatingHostKey) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return r.current().Sign(rand, data)
}

// A host that has changed its key is judged again when the connection renews
// its own keys, and the time limit on opening it must not come back with that.
func TestSSHTunnelOutlivesTheHandshakeTimeout(t *testing.T) {
	t.Parallel()
	hostKey := &rotatingHostKey{Signer: ed25519HostKey(t), next: ed25519HostKey(t)}
	addr := startSSHServerWithHostKeys(t, hostKey)
	echoAddr := startEchoServer(t)

	const timeout = time.Second
	var checks atomic.Int32
	config := handshakeConfig(t, timeout, func(string, net.Addr, ssh.PublicKey) error {
		checks.Add(1)
		return nil
	})
	config.RekeyThreshold = 256
	client, err := dialSSH(addr, config)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = client.Close() }()
	hostKey.rotated.Store(true)

	conn, err := client.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("dial through the tunnel: %v", err)
	}
	defer func() { _ = conn.Close() }()

	line := []byte(strings.Repeat("x", 511) + "\n")
	exchange := func() {
		t.Helper()
		if _, err := conn.Write(line); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, len(line))); err != nil {
			t.Fatalf("read: %v", err)
		}
	}

	for start := time.Now(); checks.Load() < 2; exchange() {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the host's new key was never judged")
		}
	}
	time.Sleep(2 * timeout)
	exchange()
}
