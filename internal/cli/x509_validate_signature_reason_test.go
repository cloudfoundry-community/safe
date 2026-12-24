package cli

// A signature check fails for more reasons than the wrong signer: an
// algorithm Go no longer trusts, or a CA that may not sign certificates. All
// of them used to come out as "was not signed by", and nothing else.

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

func TestValidateSaysWhyTheSignatureCheckFailed(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	ca := newCA(t, "ca")
	storeCert(t, fv, "secret/ca", ca)
	storeCert(t, fv, "secret/other", newCA(t, "other"))

	leaf, err := vault.NewCertificate("CN=leaf", []string{"leaf"}, []string{"server_auth"},
		"sha1-rsa", vault.KeySpec{Algorithm: "rsa", Bits: 2048})
	if err != nil {
		t.Fatalf("NewCertificate: %v", err)
	}
	if err := ca.Sign(leaf, time.Hour); err != nil {
		t.Fatalf("sign the certificate: %v", err)
	}
	storeCert(t, fv, "secret/sha1", leaf)
	storeCert(t, fv, "secret/leaf", newLeaf(t, ca, "leaf"))

	for _, tc := range []struct{ path, ca, reason string }{
		{"secret/sha1", "secret/ca", "insecure algorithm SHA1-RSA"},
		{"secret/leaf", "secret/other", "verification error"},
	} {
		c := newX509CLI(t)
		c.opt.X509.Validate.SignedBy = tc.ca
		err := c.cmdX509Validate("x509 validate", tc.path)
		if err == nil {
			t.Errorf("validate --signed-by %s %s = nil, want an error", tc.ca, tc.path)
			continue
		}
		if want := tc.path + " was not signed by " + tc.ca; !strings.HasPrefix(err.Error(), want) {
			t.Errorf("error = %q, want it to begin %q", err, want)
		}
		if !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("error = %q, want it to give the reason %q", err, tc.reason)
		}
	}
}
