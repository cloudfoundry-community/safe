package vault

// An SSH server usually has a host key of every type, and presents the one the
// client puts first. known_hosts usually holds the one key that was accepted
// when the host was first met. Asking for them in a fixed order had the server
// present a key that was not on file, which reads as somebody in the middle.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func signerFor(t *testing.T, key crypto.Signer, err error) ssh.Signer {
	t.Helper()
	if err != nil {
		t.Fatalf("generate a host key: %v", err)
	}
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatalf("make a signer of the host key: %v", err)
	}
	return signer
}

func ecdsaHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return signerFor(t, key, err)
}

func rsaHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	return signerFor(t, key, err)
}

func ed25519HostKey(t *testing.T) ssh.Signer {
	t.Helper()
	signer, _ := makeSSHKeyPair(t)
	return signer
}

// startSSHServerWithHostKeys serves SSH with the host keys given.
func startSSHServerWithHostKeys(t *testing.T, keys ...ssh.Signer) string {
	t.Helper()
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	for _, key := range keys {
		config.AddHostKey(key)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, aerr := listener.Accept()
			if aerr != nil {
				return
			}
			go serveFakeSSH(conn, config)
		}
	}()
	return listener.Addr().String()
}

// openTunnel opens a tunnel to addr against the known_hosts file named.
func openTunnel(t *testing.T, addr, knownHosts string) error {
	t.Helper()
	_, loginKey := makeSSHKeyPair(t)
	client, err := StartSSHTunnel(SOCKS5SSHConfig{
		Host:           addr,
		User:           "someone",
		PrivateKey:     loginKey,
		KnownHostsFile: knownHosts,
	})
	if err == nil {
		_ = client.Close()
	}
	return err
}

func TestTunnelAsksForAHostKeyItKnows(t *testing.T) {
	t.Parallel()
	ec, ed, rsaKey := ecdsaHostKey(t), ed25519HostKey(t), rsaHostKey(t)
	addr := startSSHServerWithHostKeys(t, ec, ed, rsaKey)

	for _, tc := range []struct {
		name  string
		known ssh.Signer
	}{
		{"ed25519", ed},
		{"ecdsa", ec},
		{"rsa", rsaKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			knownHosts := filepath.Join(t.TempDir(), "known_hosts")
			writeKnownHostsFixture(t, knownHosts, addr, tc.known.PublicKey())
			if err := openTunnel(t, addr, knownHosts); err != nil {
				t.Errorf("the host's own %s key is on file, and the tunnel was refused: %v", tc.name, err)
			}
		})
	}
}

// Putting the known types first must not leave the others out: a host that no
// longer has the key on file still has to get as far as being refused for it.
func TestTunnelStillRefusesAHostThatDroppedItsKnownKey(t *testing.T) {
	t.Parallel()
	addr := startSSHServerWithHostKeys(t, ecdsaHostKey(t))
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	writeKnownHostsFixture(t, knownHosts, addr, makeEd25519PublicKey(t))

	err := openTunnel(t, addr, knownHosts)
	if err == nil {
		t.Fatal("a host presenting a key that is not the one on file was accepted")
	}
	if !strings.Contains(err.Error(), "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		t.Errorf("error = %v, want the host key conflict", err)
	}
}

// A host vouched for by an authority has to present its certificate, whatever
// type of key the authority happens to have.
func TestTunnelAcceptsAHostCertifiedByAKnownAuthority(t *testing.T) {
	t.Parallel()
	authority, plain := ed25519HostKey(t), ed25519HostKey(t)
	cert := &ssh.Certificate{
		Key:             plain.PublicKey(),
		CertType:        ssh.HostCert,
		ValidPrincipals: []string{"127.0.0.1"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatalf("certify the host: %v", err)
	}
	certified, err := ssh.NewCertSigner(cert, plain)
	if err != nil {
		t.Fatalf("make a signer of the certificate: %v", err)
	}
	addr := startSSHServerWithHostKeys(t, plain, certified)

	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	line := "@cert-authority " + knownhosts.Line([]string{knownhosts.Normalize(addr)}, authority.PublicKey())
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	if err := openTunnel(t, addr, knownHosts); err != nil {
		t.Errorf("a certified host was refused: %v", err)
	}
}

func TestHostKeyAlgorithmsAreLeftAloneForAnUnknownHost(t *testing.T) {
	t.Parallel()
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	writeKnownHostsFixture(t, knownHosts, "elsewhere.example.com:22", makeEd25519PublicKey(t))
	algos, err := hostKeyAlgorithms(knownHosts, "bastion.example.com:22")
	if err != nil {
		t.Fatalf("hostKeyAlgorithms: %v", err)
	}
	if algos != nil {
		t.Errorf("got %q for a host that is not on file, want the defaults left alone", algos)
	}
}

func TestHostKeyAlgorithmsReorderWithoutDroppingAny(t *testing.T) {
	t.Parallel()
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	seedKnownHosts(t, knownHosts, "bastion.example.com:22", makeRSAPublicKey(t), makeEd25519PublicKey(t))
	algos, err := hostKeyAlgorithms(knownHosts, "bastion.example.com:22")
	if err != nil {
		t.Fatalf("hostKeyAlgorithms: %v", err)
	}

	plain := slices.DeleteFunc(slices.Clone(algos), func(a string) bool { return strings.Contains(a, "-cert-") })
	want := []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA, ssh.KeyAlgoED25519}
	if len(plain) < len(want) || !slices.Equal(plain[:len(want)], want) {
		t.Errorf("plain algorithms = %q, want them to begin %q", plain, want)
	}
	for _, a := range ssh.SupportedAlgorithms().HostKeys {
		if n := len(slices.DeleteFunc(slices.Clone(algos), func(b string) bool { return a != b })); n != 1 {
			t.Errorf("%s is offered %d times, want once", a, n)
		}
	}
}
