package vault

// A Vault behind a bastion usually has a name that means something only on the
// bastion's side of it. Looking the name up here first failed before the
// tunnel was ever used, and told the local name server about it as well.

import (
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/proxy"
)

// farSide stands in for the dial function of an SSH tunnel. It records every
// address asked of it, and connects to where dial says.
type farSide struct {
	mu    sync.Mutex
	asked []string
	dial  func(addr string) (net.Conn, error)
}

func (f *farSide) Dial(_, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.asked = append(f.asked, addr)
	f.mu.Unlock()
	return f.dial(addr)
}

func (f *farSide) addresses() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

// dialThrough asks a SOCKS5 server in front of far for a connection to addr.
func dialThrough(t *testing.T, far *farSide, addr string) error {
	t.Helper()
	socksAddr, closer, err := StartSOCKS5Server(far.Dial)
	if err != nil {
		t.Fatalf("StartSOCKS5Server: %v", err)
	}
	t.Cleanup(func() { _ = closer() })
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatalf("proxy.SOCKS5: %v", err)
	}
	conn, err := dialer.Dial("tcp", addr)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func isIPAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(host) != nil
}

func TestTunnelResolvesNamesOnTheFarSide(t *testing.T) {
	t.Parallel()
	echoAddr := startEchoServer(t)
	far := &farSide{dial: func(string) (net.Conn, error) { return net.Dial("tcp", echoAddr) }}

	const name = "vault.internal.invalid:8200"
	if err := dialThrough(t, far, name); err != nil {
		t.Fatalf("dialing a name only the far side knows: %v", err)
	}
	if got := far.addresses(); !slices.Equal(got, []string{name}) {
		t.Errorf("the far side was asked for %q, want only %q", got, name)
	}
}

func TestTunnelFallsBackToANameOnlyKnownHere(t *testing.T) {
	t.Parallel()
	echoAddr := startEchoServer(t)
	far := &farSide{dial: func(addr string) (net.Conn, error) {
		if !isIPAddress(addr) {
			return nil, errors.New("no such host over here")
		}
		return net.Dial("tcp", echoAddr)
	}}

	if err := dialThrough(t, far, "localhost:8200"); err != nil {
		t.Fatalf("dialing a name only this machine knows: %v", err)
	}
	got := far.addresses()
	if len(got) != 2 || got[0] != "localhost:8200" || !isIPAddress(got[1]) || !strings.HasSuffix(got[1], ":8200") {
		t.Errorf("the far side was asked for %q, want the name and then an address for it", got)
	}
}

func TestTunnelReportsTheFarSidesReasonFirst(t *testing.T) {
	t.Parallel()
	refuse := func(addr string) (net.Conn, error) { return nil, errors.New("cannot reach " + addr) }

	for _, tc := range []struct {
		name  string
		addr  string
		dials int
	}{
		{"a name nobody knows", "vault.internal.invalid:8200", 1},
		{"a name that is known here and does not help", "localhost:8200", 2},
		{"an address", "127.0.0.1:8200", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			far := &farSide{dial: refuse}
			_, err := dialNamedFirst(far.Dial)(t.Context(), "tcp", tc.addr)
			if err == nil || !strings.HasPrefix(err.Error(), "cannot reach "+tc.addr) {
				t.Errorf("error = %v, want it to begin with why the far side could not reach %s", err, tc.addr)
			}
			if got := far.addresses(); len(got) != tc.dials {
				t.Errorf("the far side was asked for %q, want %d dials", got, tc.dials)
			}
		})
	}
}
