package cli

// Revoking records the serial number of a certificate on its CA's list. The
// private key of the certificate being revoked has no part in that, and may
// have been destroyed for the reason the certificate is being revoked.

import "testing"

func TestRevokeNeedsOnlyTheCertificateBeingRevoked(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	ca := newECCA(t, "ca")
	leaf := newECLeaf(t, ca, "leaf")
	storeCert(t, fv, "secret/ca", ca)
	storeCert(t, fv, "secret/leaf", leaf)
	fv.set("secret/leaf", map[string]string{"certificate": fv.get("secret/leaf")["certificate"]})

	c := newX509CLI(t)
	c.opt.X509.Revoke.SignedBy = "secret/ca"
	if err := c.cmdX509Revoke("x509 revoke", "secret/leaf"); err != nil {
		t.Fatalf("revoking a certificate stored without its key: %v", err)
	}

	after, err := readStoredX509(t, fv, "secret/ca")
	if err != nil {
		t.Fatalf("read the CA back: %v", err)
	}
	if !after.HasRevoked(leaf) {
		t.Error("the certificate is not on the revocation list")
	}
}
