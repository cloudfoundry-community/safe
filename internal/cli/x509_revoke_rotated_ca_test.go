package cli

// Reissuing a CA replaces its key and keeps its name, and the certificates it
// signed before that no longer verify against it. Saying such a certificate
// "was not signed by" the CA sent people looking for another one.

import (
	"strings"
	"testing"
)

func TestRevokeSaysWhenTheCAHasBeenReissued(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	before := newECCA(t, "ca")
	storeCert(t, fv, "secret/leaf", newECLeaf(t, before, "leaf"))
	storeCert(t, fv, "secret/ca", newECCA(t, "ca"))
	list := fv.get("secret/ca")["crl"]

	c := newX509CLI(t)
	c.opt.X509.Revoke.SignedBy = "secret/ca"
	err := c.cmdX509Revoke("x509 revoke", "secret/leaf")
	if err == nil {
		t.Fatal("revoking under a key that did not sign the certificate = nil, want an error")
	}
	for _, want := range []string{
		"secret/leaf was issued before secret/ca was reissued",
		"cannot be revoked under the new key",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
	if fv.get("secret/ca")["crl"] != list {
		t.Error("the revocation list was changed")
	}
}

// Everything else that fails the signature check is still a certificate this
// CA did not sign: one from another CA, and one that names this CA's own key
// and carries a signature that key did not make.
func TestRevokeStillRefusesAForeignCertificate(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store func(t *testing.T, fv *cliFakeVault)
	}{
		{"another authority", func(t *testing.T, fv *cliFakeVault) {
			storeCert(t, fv, "secret/leaf", newECLeaf(t, newECCA(t, "other"), "leaf"))
		}},
		{"a damaged signature", func(t *testing.T, fv *cliFakeVault) {
			ca, err := readStoredX509(t, fv, "secret/ca")
			if err != nil {
				t.Fatalf("read the CA: %v", err)
			}
			impostor := newECCA(t, "ca")
			impostor.Certificate.SubjectKeyId = ca.Certificate.SubjectKeyId
			storeCert(t, fv, "secret/leaf", newECLeaf(t, impostor, "leaf"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			storeCert(t, fv, "secret/ca", newECCA(t, "ca"))
			tc.store(t, fv)

			c := newX509CLI(t)
			c.opt.X509.Revoke.SignedBy = "secret/ca"
			err := c.cmdX509Revoke("x509 revoke", "secret/leaf")
			if err == nil || !strings.Contains(err.Error(), "secret/leaf was not signed by secret/ca") {
				t.Errorf("error = %v, want it to say the CA did not sign the certificate", err)
			}
		})
	}
}
