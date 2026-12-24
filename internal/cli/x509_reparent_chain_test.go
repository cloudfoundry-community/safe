package cli

// A certificate stored together with the CA that issued it has to change
// companions when it moves to another CA. A server hands out the bundle as it
// is, and with the wrong intermediate in it clients have no way to the root.

import (
	"bytes"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

func bundled(t *testing.T, fv *cliFakeVault, path string) []string {
	t.Helper()
	x, err := readStoredX509(t, fv, path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	names := []string{}
	for _, c := range x.Intermediaries {
		names = append(names, c.Subject.CommonName)
	}
	return names
}

func TestMovingACertificateReplacesItsChain(t *testing.T) {
	chainOf := func(cas ...*vault.X509) []*x509.Certificate {
		var chain []*x509.Certificate
		for _, ca := range cas {
			c, err := x509.ParseCertificate(ca.Certificate.Raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			chain = append(chain, c)
		}
		return chain
	}
	root := newECCA(t, "root")
	middle := newECIntermediate(t, root, "middle")
	inter := newECIntermediate(t, middle, "inter")
	inter.Intermediaries = chainOf(middle)
	old := newECIntermediate(t, root, "old")

	for _, tc := range []struct {
		name     string
		chain    []*x509.Certificate
		signedBy string
		want     []string
	}{
		{"to an intermediate CA", chainOf(old), "secret/inter", []string{"inter", "middle"}},
		{"to a root CA", chainOf(old), "secret/root", []string{}},
		{"to its own signature", chainOf(old), "secret/leaf", []string{}},
		{"nowhere", chainOf(old), "secret/old", []string{"old"}},
		{"without a chain to begin with", nil, "secret/inter", []string{}},
	} {
		for _, op := range []struct {
			name string
			run  func(c *CLI) error
		}{
			{"renew", func(c *CLI) error {
				c.opt.X509.Renew.SignedBy = tc.signedBy
				return c.cmdX509Renew("x509 renew", "secret/leaf")
			}},
			{"reissue", func(c *CLI) error {
				c.opt.X509.Reissue.SignedBy = tc.signedBy
				return c.cmdX509Reissue("x509 reissue", "secret/leaf")
			}},
		} {
			t.Run(op.name+" "+tc.name, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				storeCert(t, fv, "secret/root", root)
				storeCert(t, fv, "secret/inter", inter)
				storeCert(t, fv, "secret/old", old)
				leaf := newECLeaf(t, old, "leaf")
				leaf.Intermediaries = tc.chain
				storeCert(t, fv, "secret/leaf", leaf)

				var err error
				captureStdout(t, func() { captureStderr(t, func() { err = op.run(newX509CLI(t)) }) })
				if err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				if got := bundled(t, fv, "secret/leaf"); !slices.Equal(got, tc.want) {
					t.Errorf("the certificate is bundled with %q, want %q", got, tc.want)
				}
				stored := fv.get("secret/leaf")
				if stored["combined"] != stored["certificate"]+stored["key"] {
					t.Error("combined is not the certificate and its key")
				}
			})
		}
	}
}

// The CA that signs is the one found when it is saved, and so is its chain.
func TestMovingACertificateTakesTheChainOfTheCAThatSigned(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	root := newECCA(t, "root")
	old := newECIntermediate(t, root, "old")
	leaf := newECLeaf(t, old, "leaf")
	leaf.Intermediaries = []*x509.Certificate{old.Certificate}
	storeCertV2(t, fv, "secret/leaf", leaf)
	storeCertV2(t, fv, "secret/new", newECIntermediate(t, root, "new"))
	swapped := newECIntermediate(t, root, "new")
	fv.afterRequest(`^GET /v1/secret/data/new(\?.*)?$`, 2, injectConcurrentCAKeySwap(t, fv, "secret/new", swapped))

	c := newX509CLI(t)
	c.opt.X509.Renew.SignedBy = "secret/new"
	var err error
	captureStdout(t, func() { captureStderr(t, func() { err = c.cmdX509Renew("x509 renew", "secret/leaf") }) })
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	s := vault.NewSecret()
	if err := s.Set("certificate", latestV2(t, fv, "secret/leaf")["certificate"], false); err != nil {
		t.Fatal(err)
	}
	x, err := s.X509(false)
	if err != nil {
		t.Fatalf("parse the result: %v", err)
	}
	if len(x.Intermediaries) != 1 || !bytes.Equal(x.Intermediaries[0].Raw, swapped.Certificate.Raw) {
		t.Fatalf("the certificate is bundled with %d others, want the CA that signed it", len(x.Intermediaries))
	}
	if err := x.Certificate.CheckSignatureFrom(x.Intermediaries[0]); err != nil {
		t.Errorf("the bundled CA did not sign the certificate: %v", err)
	}
}
