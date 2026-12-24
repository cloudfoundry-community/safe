package vault

// Every write of a CA signs its revocation list afresh, and Go refuses to do
// that for a certificate without the crl_sign key usage. A certificate that
// states no key usages at all is not restricted in any (RFC 5280, 4.2.1.3),
// and many older CAs are like that.

import (
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestCAWithoutKeyUsagesSignsItsRevocationList(t *testing.T) {
	t.Parallel()
	ca := parseX509(t, importCertificate(t, caTemplate("old", 0), nil))
	stored, err := ca.Secret(false)
	if err != nil {
		t.Fatalf("save the CA: %v", err)
	}

	block, _ := pem.Decode([]byte(stored.Get("crl")))
	if block == nil {
		t.Fatal("no revocation list was stored")
	}
	list, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		t.Fatalf("parse the revocation list: %v", err)
	}
	//Checked with the key alone: Go's own check of a list against a
	// certificate wants the usage this certificate does not state.
	if err := ca.Certificate.CheckSignature(list.SignatureAlgorithm, list.RawTBSRevocationList, list.Signature); err != nil {
		t.Errorf("the CA did not sign the list: %v", err)
	}
	if usage := parseX509(t, stored).Certificate.KeyUsage; usage != 0 || ca.Certificate.KeyUsage != 0 {
		t.Errorf("saving the CA changed its key usages to %v (%v in memory)", usage, ca.Certificate.KeyUsage)
	}
}

func TestCAWhoseKeyUsagesLeaveOutCRLSignIsRefused(t *testing.T) {
	t.Parallel()
	ca := parseX509(t, importCertificate(t, caTemplate("strict", x509.KeyUsageCertSign), nil))
	if _, err := ca.Secret(false); err == nil || !strings.Contains(err.Error(), "crl_sign") {
		t.Errorf("error = %v, want one that says crl_sign is missing", err)
	}
}
