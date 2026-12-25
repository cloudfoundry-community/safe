package vault

// The time limit on opening a tunnel stops while the host key is judged. It has
// to start again afterwards, or a host that goes quiet during the login holds
// safe forever.

import (
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHLoginGivesUpOnAHostThatStopsAnswering(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	loginSeen := make(chan struct{}, 1)
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			select {
			case loginSeen <- struct{}{}:
			default:
			}
			<-done
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(ed25519HostKey(t))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	//Lets the server go, and with it a client that is still waiting.
	defer close(done)
	go func() {
		conn, aerr := listener.Accept()
		if aerr != nil {
			return
		}
		serveFakeSSH(conn, config)
	}()

	//Long enough for a loaded machine to get through the key exchange.
	const timeout = 2 * time.Second
	judged := make(chan struct{}, 1)
	clientConfig := handshakeConfig(t, timeout, func(string, net.Addr, ssh.PublicKey) error {
		judged <- struct{}{}
		return nil
	})
	result := make(chan error, 1)
	go func() {
		client, derr := dialSSH(listener.Addr().String(), clientConfig)
		if derr == nil {
			_ = client.Close()
		}
		result <- derr
	}()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a login nobody answered succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting on a host that stopped answering during the login")
	}
	for name, reached := range map[string]chan struct{}{"the host key was judged": judged, "the login began": loginSeen} {
		select {
		case <-reached:
		default:
			t.Errorf("it gave up before %s", name)
		}
	}
}
