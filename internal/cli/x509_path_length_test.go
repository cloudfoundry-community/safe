package cli

// A CA with a path length limit of 0 may sign certificates but not other CAs.
// A CA it signs anyway looks fine until a client meets something that CA
// issued.

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestSigningACAUnderAPathLengthOfZeroWarns(t *testing.T) {
	const warning = "path length limit of 0"
	issue := func(ca bool, paths ...string) func(c *CLI) error {
		return func(c *CLI) error {
			c.opt.X509.Issue.CA = ca
			c.opt.X509.Issue.SignedBy = "secret/ca"
			c.opt.X509.Issue.Name = []string{"new.example.com"}
			c.opt.X509.Issue.Type = "ed25519"
			return c.cmdX509Issue("x509 issue", paths...)
		}
	}
	renew := func(path string) func(c *CLI) error {
		return func(c *CLI) error {
			c.opt.X509.Renew.SignedBy = "secret/ca"
			return c.cmdX509Renew("x509 renew", path)
		}
	}
	reissue := func(path string) func(c *CLI) error {
		return func(c *CLI) error {
			c.opt.X509.Reissue.SignedBy = "secret/ca"
			return c.cmdX509Reissue("x509 reissue", path)
		}
	}

	for _, tc := range []struct {
		name  string
		limit func(ca *x509.Certificate)
		run   func(c *CLI) error
		want  int
	}{
		{"issue a CA", limitZero, issue(true, "secret/new"), 1},
		{"issue two CAs", limitZero, issue(true, "secret/new", "secret/newer"), 1},
		{"issue a certificate", limitZero, issue(false, "secret/new"), 0},
		{"renew a CA", limitZero, renew("secret/sub"), 1},
		{"reissue a CA", limitZero, reissue("secret/sub"), 1},
		{"renew a certificate", limitZero, renew("secret/leaf"), 0},
		{"renew the authority itself", limitZero, renew("secret/ca"), 0},
		{"issue a CA under a limit of 1", func(ca *x509.Certificate) { ca.MaxPathLen = 1 }, issue(true, "secret/new"), 0},
		{"issue a CA under no limit", func(ca *x509.Certificate) { ca.MaxPathLen = -1 }, issue(true, "secret/new"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			template := &x509.Certificate{
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			template.Subject.CommonName = "ca"
			tc.limit(template)
			storeImportedCA(t, fv, importedCert(t, template))
			ca, err := readStoredX509WithKey(t, fv, "secret/ca")
			if err != nil {
				t.Fatalf("read the CA: %v", err)
			}
			sub := newECCA(t, "sub")
			if err := ca.Sign(sub, 24*time.Hour); err != nil {
				t.Fatalf("sign the intermediate: %v", err)
			}
			storeCert(t, fv, "secret/sub", sub)

			var stdout, stderr string
			stdout = captureStdout(t, func() {
				stderr = captureStderr(t, func() { err = tc.run(newX509CLI(t)) })
			})
			if err != nil {
				t.Fatalf("%s: %v, want a warning at most", tc.name, err)
			}
			if n := strings.Count(stderr, warning); n != tc.want {
				t.Errorf("stderr has the warning %d times, want %d:\n%s", n, tc.want, stderr)
			}
			if tc.want > 0 && !strings.Contains(stderr, "secret/ca") {
				t.Errorf("the warning does not name the CA:\n%s", stderr)
			}
			if strings.Contains(stdout, warning) {
				t.Errorf("the warning is on stdout:\n%s", stdout)
			}
		})
	}
}

func limitZero(ca *x509.Certificate) { ca.MaxPathLenZero = true }
