package cli

// Self-signed is a statement about who signed a certificate, and two
// different certificates can go by one name.

import (
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// throughVault stores a certificate and reads it back, which is the form that
// `safe x509 show' has one in.
func throughVault(t *testing.T, x *vault.X509) *vault.X509 {
	t.Helper()
	s, err := x.Secret(false)
	if err != nil {
		t.Fatalf("Secret: %v", err)
	}
	read, err := s.X509(false)
	if err != nil {
		t.Fatalf("read the certificate back: %v", err)
	}
	return read
}

func TestShowSaysSelfSignedOnlyOfACertificateThatIs(t *testing.T) {
	ca := newECCA(t, "same")

	//An attribute safe does not print sets these two names apart.
	street := newECCA(t, "street")
	street.Certificate.Subject.StreetAddress = []string{"1 Main St"}
	if err := street.Sign(street, time.Hour); err != nil {
		t.Fatalf("sign the CA again: %v", err)
	}
	unprinted := throughVault(t, newECLeaf(t, throughVaultCA(t, street), "street"))

	for _, tc := range []struct {
		name string
		cert *vault.X509
		self bool
	}{
		{"a CA that signed itself", throughVault(t, ca), true},
		{"a certificate with the name of its CA", throughVault(t, newECLeaf(t, ca, "same")), false},
		{"names that differ in what is not printed", unprinted, false},
		{"a certificate with another name", throughVault(t, newECLeaf(t, ca, "leaf")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := showOutput(t, tc.cert)
			if got := strings.Contains(out, "self-signed"); got != tc.self {
				t.Errorf("reported as self-signed = %v, want %v:\n%s", got, tc.self, out)
			}
			if got := strings.Contains(out, "issued by:"); got == tc.self {
				t.Errorf("reported an issuer = %v, want %v:\n%s", got, !tc.self, out)
			}
		})
	}
}

// throughVaultCA is throughVault for a certificate that has more signing to
// do, and needs its key back.
func throughVaultCA(t *testing.T, x *vault.X509) *vault.X509 {
	t.Helper()
	read := throughVault(t, x)
	read.PrivateKey = x.PrivateKey
	return read
}
