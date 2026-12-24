package cli

// Whatever is wrong with the flags is known before anything is asked of the
// Vault, and long before an RSA key has been generated for nothing.

import (
	"strings"
	"testing"
)

func TestIssueChecksItsFlagsBeforeItReadsTheCA(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(c *CLI)
		want string
	}{
		{"ttl", func(c *CLI) { c.opt.X509.Issue.TTL = "soonish" }, "soonish"},
		{"key usage", func(c *CLI) { c.opt.X509.Issue.KeyUsage = []string{"sign_things"} }, "sign_things"},
		{"signature algorithm", func(c *CLI) { c.opt.X509.Issue.SigAlgorithm = "rot13" }, "rot13"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			storeCert(t, fv, "secret/ca", newECCA(t, "ca"))
			c := batchIssueCLI(t)
			tc.set(c)

			fv.forgetRequests()
			err := c.cmdX509Issue("x509 issue", "secret/new")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to name %q", err, tc.want)
			}
			if n := countRequests(fv.requests(), "secret/ca"); n != 0 {
				t.Errorf("the CA was asked for %d times before the flag was refused", n)
			}
		})
	}
}
