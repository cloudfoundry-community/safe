package cli

// A certificate is handed out with the bundle it is stored with, and that is
// all a client has to get from it to the root. The CA that signs a renewal may
// have been renewed or reissued since the bundle was made, and then the copy
// of it in there is no longer the one that vouches for the certificate.

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// issued is the certificate x holds now, which signing x again leaves alone.
func issued(t *testing.T, x *vault.X509) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(x.Certificate.Raw)
	if err != nil {
		t.Fatalf("parse %s: %v", x.Subject(), err)
	}
	return c
}

// newDeepRoot is newECCA for a root with room for two CAs below it.
func newDeepRoot(t *testing.T) *vault.X509 {
	t.Helper()
	root := newECCA(t, "root")
	root.Certificate.MaxPathLen = 2
	signAgain(t, root, root, 24*time.Hour)
	return root
}

// signAgain renews x under parent, keeping its key.
func signAgain(t *testing.T, parent, x *vault.X509, ttl time.Duration) {
	t.Helper()
	if err := parent.Sign(x, ttl); err != nil {
		t.Fatalf("sign %s again: %v", x.Subject(), err)
	}
}

// writePEM writes certificates to a file for openssl to read.
func writePEM(t *testing.T, name string, certs ...*x509.Certificate) string {
	t.Helper()
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// verifies reports what stands between leaf and root when bundle is the only
// source of intermediates. Go is always asked, and openssl where there is one.
func verifies(t *testing.T, root, leaf *x509.Certificate, bundle []*x509.Certificate) {
	t.Helper()
	roots, others := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range bundle {
		others.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: others, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("the bundle does not lead to the root: %v", err)
	}

	openssl, err := exec.LookPath("openssl")
	if err != nil {
		return
	}
	args := []string{"verify", "-CAfile", writePEM(t, "root.pem", root)}
	if len(bundle) > 0 {
		args = append(args, "-untrusted", writePEM(t, "bundle.pem", bundle...))
	}
	args = append(args, writePEM(t, "leaf.pem", leaf))
	if out, err := exec.Command(openssl, args...).CombinedOutput(); err != nil { // #nosec G204 -- openssl on files this test wrote
		t.Errorf("openssl verify: %v\n%s", err, out)
	}
}

var signAgainCommands = []struct {
	name string
	run  func(c *CLI, signedBy, path string) error
}{
	{"renew", func(c *CLI, signedBy, path string) error {
		c.opt.X509.Renew.SignedBy = signedBy
		return c.cmdX509Renew("x509 renew", path)
	}},
	{"reissue", func(c *CLI, signedBy, path string) error {
		c.opt.X509.Reissue.SignedBy = signedBy
		return c.cmdX509Reissue("x509 reissue", path)
	}},
}

func TestSigningAgainBundlesTheCAAsItIsNow(t *testing.T) {
	type stored struct {
		root   *vault.X509         // what clients trust
		ca     *vault.X509         // what signs
		bundle []*x509.Certificate // what the certificate is stored with
		want   []*x509.Certificate // what it has to be stored with afterwards
	}
	for _, tc := range []struct {
		name  string
		warns bool
		make  func(t *testing.T) stored
	}{
		{"renewed", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			ca := newECIntermediate(t, root, "inter")
			before := issued(t, ca)
			signAgain(t, root, ca, 90*24*time.Hour)
			return stored{root, ca, []*x509.Certificate{before}, []*x509.Certificate{issued(t, ca)}}
		}},
		{"reissued", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			before := issued(t, newECIntermediate(t, root, "inter"))
			ca := newECIntermediate(t, root, "inter")
			return stored{root, ca, []*x509.Certificate{before}, []*x509.Certificate{issued(t, ca)}}
		}},
		{"reissued, among others", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			other := issued(t, newECIntermediate(t, root, "other"))
			middle := newECIntermediate(t, root, "middle")
			before := issued(t, newECIntermediate(t, middle, "inter"))
			ca := newECIntermediate(t, middle, "inter")
			return stored{root, ca,
				[]*x509.Certificate{other, before, issued(t, middle), before},
				[]*x509.Certificate{other, issued(t, ca), issued(t, middle)}}
		}},
		{"renewed, with a cross-signed copy", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			ca := newECIntermediate(t, newECCA(t, "another root"), "inter")
			crossSigned := issued(t, ca)
			signAgain(t, root, ca, time.Hour)
			before := issued(t, ca)
			signAgain(t, root, ca, 24*time.Hour)
			return stored{root, ca,
				[]*x509.Certificate{before, crossSigned},
				[]*x509.Certificate{issued(t, ca), crossSigned}}
		}},
		{"reissued by another CA", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			oldMiddle, newMiddle := newECIntermediate(t, root, "old middle"), newECIntermediate(t, root, "new middle")
			before := issued(t, newECIntermediate(t, oldMiddle, "inter"))
			ca := newECIntermediate(t, newMiddle, "inter")
			ca.Intermediaries = []*x509.Certificate{issued(t, newMiddle)}
			return stored{root, ca,
				[]*x509.Certificate{before, issued(t, oldMiddle)},
				[]*x509.Certificate{issued(t, ca), issued(t, newMiddle), issued(t, oldMiddle)}}
		}},
		{"renewed by another CA", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			oldMiddle, newMiddle := newECIntermediate(t, root, "old middle"), newECIntermediate(t, root, "new middle")
			ca := newECIntermediate(t, oldMiddle, "inter")
			before := issued(t, ca)
			signAgain(t, newMiddle, ca, 24*time.Hour)
			ca.Intermediaries = []*x509.Certificate{issued(t, newMiddle)}
			return stored{root, ca,
				[]*x509.Certificate{before, issued(t, oldMiddle)},
				[]*x509.Certificate{issued(t, ca), issued(t, newMiddle), before, issued(t, oldMiddle)}}
		}},
		{"reissued along with the one above it", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			oldMiddle, newMiddle := newECIntermediate(t, root, "middle"), newECIntermediate(t, root, "middle")
			before := issued(t, newECIntermediate(t, oldMiddle, "inter"))
			ca := newECIntermediate(t, newMiddle, "inter")
			ca.Intermediaries = []*x509.Certificate{issued(t, newMiddle)}
			return stored{root, ca,
				[]*x509.Certificate{before, issued(t, oldMiddle)},
				[]*x509.Certificate{issued(t, ca), issued(t, newMiddle)}}
		}},
		//The CA was itself bundled before the one above it was reissued.
		{"stored behind an outdated bundle", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			oldMiddle, newMiddle := newECIntermediate(t, root, "middle"), newECIntermediate(t, root, "middle")
			ca := newECIntermediate(t, newMiddle, "inter")
			ca.Intermediaries = []*x509.Certificate{issued(t, oldMiddle)}
			same := []*x509.Certificate{issued(t, ca), issued(t, newMiddle)}
			return stored{root, ca, same, same}
		}},
		{"stored behind two outdated copies", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			root.Certificate.MaxPathLen = 3
			signAgain(t, root, root, 24*time.Hour)
			oldTop, newTop := newECIntermediate(t, root, "top"), newECIntermediate(t, root, "top")
			newTop.Certificate.MaxPathLen = 2
			signAgain(t, root, newTop, 24*time.Hour)
			middle := newECIntermediate(t, oldTop, "middle")
			ca := newECIntermediate(t, middle, "inter")
			ca.Intermediaries = []*x509.Certificate{issued(t, middle), issued(t, oldTop)}
			signAgain(t, newTop, middle, 90*24*time.Hour)
			same := []*x509.Certificate{issued(t, ca), issued(t, middle), issued(t, newTop)}
			return stored{root, ca, same, same}
		}},
		{"stored behind a shorter-lived copy", false, func(t *testing.T) stored {
			root := newDeepRoot(t)
			middle := newECIntermediate(t, root, "middle")
			ca := newECIntermediate(t, middle, "inter")
			ca.Intermediaries = []*x509.Certificate{issued(t, middle)}
			signAgain(t, root, middle, 90*24*time.Hour)
			same := []*x509.Certificate{issued(t, ca), issued(t, middle)}
			return stored{root, ca, same, same}
		}},
		{"missing from the bundle", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			ca := newECIntermediate(t, root, "inter")
			return stored{root, ca,
				[]*x509.Certificate{issued(t, root)},
				[]*x509.Certificate{issued(t, ca), issued(t, root)}}
		}},
		{"a reissued root", false, func(t *testing.T) stored {
			before := issued(t, newECCA(t, "root"))
			root := newECCA(t, "root")
			return stored{root, root, []*x509.Certificate{before}, []*x509.Certificate{issued(t, root)}}
		}},
		{"a root that is not in the bundle", false, func(t *testing.T) stored {
			root := newECCA(t, "root")
			other := issued(t, newECIntermediate(t, root, "other"))
			return stored{root, root, []*x509.Certificate{other}, []*x509.Certificate{other}}
		}},
		//Nothing that is read here knows the certificate that is missing.
		{"below one that was reissued unnoticed", true, func(t *testing.T) stored {
			root := newDeepRoot(t)
			oldMiddle, newMiddle := newECIntermediate(t, root, "middle"), newECIntermediate(t, root, "middle")
			before := issued(t, newECIntermediate(t, oldMiddle, "inter"))
			ca := newECIntermediate(t, newMiddle, "inter")
			return stored{nil, ca,
				[]*x509.Certificate{before, issued(t, oldMiddle)},
				[]*x509.Certificate{issued(t, ca), issued(t, oldMiddle)}}
		}},
	} {
		for _, op := range signAgainCommands {
			t.Run(op.name+" under a CA "+tc.name, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				at := tc.make(t)
				storeCert(t, fv, "secret/ca", at.ca)
				leaf := newECLeaf(t, at.ca, "leaf")
				leaf.Intermediaries = at.bundle
				storeCert(t, fv, "secret/leaf", leaf)

				var err error
				var stderr string
				captureStdout(t, func() {
					stderr = captureStderr(t, func() { err = op.run(newX509CLI(t), "secret/ca", "secret/leaf") })
				})
				if err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				if got := strings.Contains(stderr, "will not verify"); got != tc.warns {
					t.Errorf("warned about the bundle = %v, want %v: %q", got, tc.warns, stderr)
				}
				got, err := readStoredX509(t, fv, "secret/leaf")
				if err != nil {
					t.Fatalf("read the result: %v", err)
				}
				if len(got.Intermediaries) != len(at.want) {
					t.Fatalf("bundled with %d others, want %d", len(got.Intermediaries), len(at.want))
				}
				for i, want := range at.want {
					if !bytes.Equal(got.Intermediaries[i].Raw, want.Raw) {
						t.Errorf("#%d in the bundle is not the %s wanted there", i+1, want.Subject)
					}
				}
				if at.root != nil {
					verifies(t, issued(t, at.root), got.Certificate, got.Intermediaries)
				}
			})
		}
	}
}

// A self-signed certificate is its own CA, and what it replaces is not to stay
// behind it.
func TestSigningItselfAgainDropsItsOldCopy(t *testing.T) {
	for _, op := range signAgainCommands {
		t.Run(op.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			root := newECCA(t, "root")
			other := issued(t, newECCA(t, "other"))
			root.Intermediaries = []*x509.Certificate{issued(t, root), other}
			storeCert(t, fv, "secret/root", root)

			var err error
			captureStdout(t, func() { err = op.run(newX509CLI(t), "", "secret/root") })
			if err != nil {
				t.Fatalf("%s: %v", op.name, err)
			}
			got, err := readStoredX509(t, fv, "secret/root")
			if err != nil {
				t.Fatalf("read the result: %v", err)
			}
			if len(got.Intermediaries) != 1 || !bytes.Equal(got.Intermediaries[0].Raw, other.Raw) {
				t.Errorf("bundled with %d others, want only the unrelated one", len(got.Intermediaries))
			}
		})
	}
}
