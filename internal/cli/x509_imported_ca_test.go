package cli

// A CA made somewhere else and put into the Vault by hand: a certificate and
// its key, without the serial counter and revocation list safe keeps.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// importedCert self-signs template with a new key and returns the attributes
// an imported certificate has.
func importedCert(t *testing.T, template *x509.Certificate) map[string]string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	template.SerialNumber = big.NewInt(77)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(10 * 24 * time.Hour)
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal the key: %v", err)
	}
	return map[string]string{
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})),
		"key":         string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}
}

// importedCA is a self-signed CA with the key usages given.
func importedCA(t *testing.T, cn string, usage x509.KeyUsage) map[string]string {
	t.Helper()
	template := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: usage}
	template.Subject.CommonName = cn
	return importedCert(t, template)
}

// caCommands runs every command that writes a CA back, each against one
// stored at secret/ca, with a certificate it signed at secret/leaf.
var caCommands = []struct {
	name string
	run  func(c *CLI) error
}{
	{"issue", func(c *CLI) error {
		c.opt.X509.Issue.SignedBy = "secret/ca"
		c.opt.X509.Issue.Name = []string{"new.example.com"}
		c.opt.X509.Issue.Type = "ed25519"
		return c.cmdX509Issue("x509 issue", "secret/new")
	}},
	{"renew the CA", func(c *CLI) error { return c.cmdX509Renew("x509 renew", "secret/ca") }},
	{"renew a certificate", func(c *CLI) error {
		c.opt.X509.Renew.SignedBy = "secret/ca"
		return c.cmdX509Renew("x509 renew", "secret/leaf")
	}},
	{"reissue the CA", func(c *CLI) error { return c.cmdX509Reissue("x509 reissue", "secret/ca") }},
	{"reissue a certificate", func(c *CLI) error {
		c.opt.X509.Reissue.SignedBy = "secret/ca"
		return c.cmdX509Reissue("x509 reissue", "secret/leaf")
	}},
	{"revoke", func(c *CLI) error {
		c.opt.X509.Revoke.SignedBy = "secret/ca"
		return c.cmdX509Revoke("x509 revoke", "secret/leaf")
	}},
	{"crl --renew", func(c *CLI) error {
		c.opt.X509.CRL.Renew = true
		return c.cmdX509Crl("x509 crl", "secret/ca")
	}},
}

// storeImportedCA stores ca at secret/ca, and a certificate it signed at
// secret/leaf.
func storeImportedCA(t *testing.T, fv *cliFakeVault, ca map[string]string) {
	t.Helper()
	fv.set("secret/ca", ca)
	signer, err := readStoredX509WithKey(t, fv, "secret/ca")
	if err != nil {
		t.Fatalf("read the CA: %v", err)
	}
	storeCert(t, fv, "secret/leaf", newECLeaf(t, signer, "leaf.example.com"))
}

func TestCAWithoutKeyUsagesCanStillDoEverything(t *testing.T) {
	for _, tc := range caCommands {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			storeImportedCA(t, fv, importedCA(t, "ca", 0))

			var err error
			captureStdout(t, func() { err = tc.run(newX509CLI(t)) })
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if fv.get("secret/ca")["crl"] == "" {
				t.Error("the CA was stored without a revocation list")
			}
		})
	}
}

func TestCAWithoutCRLSignIsRefusedWithTheRemedy(t *testing.T) {
	for _, tc := range caCommands {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			storeImportedCA(t, fv, importedCA(t, "ca", x509.KeyUsageCertSign))
			before := fv.get("secret/ca")["certificate"]

			var err error
			captureStdout(t, func() { err = tc.run(newX509CLI(t)) })
			if err == nil {
				t.Fatalf("%s = nil, want a refusal", tc.name)
			}
			for _, want := range []string{"secret/ca", "crl_sign", "safe x509 renew -u key_cert_sign -u crl_sign secret/ca"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to contain %q", err, want)
				}
			}
			if fv.get("secret/ca")["certificate"] != before {
				t.Error("the CA was changed")
			}
		})
	}
}

func TestTheRemedyForAMissingCRLSignWorks(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	storeImportedCA(t, fv, importedCA(t, "ca", x509.KeyUsageCertSign))

	c := newX509CLI(t)
	c.opt.X509.Renew.KeyUsage = []string{"key_cert_sign", "crl_sign"}
	var err error
	captureStdout(t, func() { err = c.cmdX509Renew("x509 renew", "secret/ca") })
	if err != nil {
		t.Fatalf("renew with the usages asked for: %v", err)
	}
	c = newX509CLI(t)
	c.opt.X509.Revoke.SignedBy = "secret/ca"
	if err := c.cmdX509Revoke("x509 revoke", "secret/leaf"); err != nil {
		t.Errorf("revoke after the renewal: %v", err)
	}
}

func TestIssuingACAWithoutCRLSign(t *testing.T) {
	for _, tc := range []struct {
		name    string
		usage   string
		refused bool
	}{
		{"usages that leave it out", "key_cert_sign", true},
		{"no usages at all", "no", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			c := newX509CLI(t)
			c.opt.X509.Issue.CA = true
			c.opt.X509.Issue.Name = []string{"ca"}
			c.opt.X509.Issue.Type = "ed25519"
			c.opt.X509.Issue.KeyUsage = []string{tc.usage}
			err := c.cmdX509Issue("x509 issue", "secret/new")
			if !tc.refused {
				if err != nil {
					t.Fatalf("issue: %v", err)
				}
				if fv.get("secret/new")["crl"] == "" {
					t.Error("the CA was stored without a revocation list")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "--key-usage crl_sign") {
				t.Errorf("error = %v, want it to name --key-usage crl_sign", err)
			}
		})
	}
}

// readStoredX509WithKey is readStoredX509 for a certificate that has to sign.
func readStoredX509WithKey(t *testing.T, fv *cliFakeVault, path string) (*vault.X509, error) {
	t.Helper()
	s := vault.NewSecret()
	for k, v := range fv.get(path) {
		if err := s.Set(k, v, false); err != nil {
			t.Fatalf("rebuild the secret at %s: %v", path, err)
		}
	}
	return s.X509(true)
}
