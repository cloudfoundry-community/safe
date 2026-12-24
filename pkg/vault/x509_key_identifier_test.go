package vault

// The key identifier of a CA is written into every certificate it issues, and
// openssl looks for the issuer by it. Renewing a CA keeps the key, so it has
// to keep the identifier as well, however whoever made the CA derived it.

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestRenewingKeepsTheKeyIdentifier(t *testing.T) {
	t.Parallel()
	ca := parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
	before := bytes.Clone(ca.Certificate.SubjectKeyId)

	//Twice, since the second is signed with what the first one changed.
	for range 2 {
		if err := ca.Sign(ca, time.Hour); err != nil {
			t.Fatalf("renew the CA: %v", err)
		}
		after := signedForm(t, ca)
		if !bytes.Equal(after.SubjectKeyId, before) {
			t.Errorf("subject key identifier went from %x to %x", before, after.SubjectKeyId)
		}
		if !bytes.Equal(after.AuthorityKeyId, before) {
			t.Errorf("authority key identifier is %x, want the CA's own %x", after.AuthorityKeyId, before)
		}
		if err := after.CheckSignatureFrom(after); err != nil {
			t.Errorf("the renewed CA does not verify: %v", err)
		}
	}
}

func TestRenewingUnderAnotherCAKeepsTheKeyIdentifier(t *testing.T) {
	t.Parallel()
	root := parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
	inter := parseX509(t, importCertificate(t, caTemplate("inter", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), root))
	before := bytes.Clone(inter.Certificate.SubjectKeyId)

	if err := root.Sign(inter, time.Hour); err != nil {
		t.Fatalf("renew the intermediate: %v", err)
	}
	after := signedForm(t, inter)
	if !bytes.Equal(after.SubjectKeyId, before) {
		t.Errorf("subject key identifier went from %x to %x", before, after.SubjectKeyId)
	}
	if !bytes.Equal(after.AuthorityKeyId, root.Certificate.SubjectKeyId) {
		t.Errorf("authority key identifier is %x, want the root's %x", after.AuthorityKeyId, root.Certificate.SubjectKeyId)
	}
}

// A new key needs a new identifier: two keys going by one is the same trouble
// from the other side.
func TestReissuingChangesTheKeyIdentifier(t *testing.T) {
	t.Parallel()
	ca := parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
	before := bytes.Clone(ca.Certificate.SubjectKeyId)
	key, _ := ecKeyPEM(t)
	ca.PrivateKey = key
	want, err := getKeyIDFromPublicKey(key.Public())
	if err != nil {
		t.Fatalf("derive the identifier: %v", err)
	}

	for range 2 {
		if err := ca.Sign(ca, time.Hour); err != nil {
			t.Fatalf("reissue the CA: %v", err)
		}
		after := signedForm(t, ca)
		if bytes.Equal(after.SubjectKeyId, before) {
			t.Error("the identifier of the old key was kept for the new one")
		}
		if !bytes.Equal(after.SubjectKeyId, want) || !bytes.Equal(after.AuthorityKeyId, want) {
			t.Errorf("identifiers are %x and %x, want %x for both", after.SubjectKeyId, after.AuthorityKeyId, want)
		}
	}
}
