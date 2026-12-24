package vault

// Fixtures for certificates safe did not make: what somebody has when they
// put a CA of their own into the Vault.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 - the usual derivation of a key identifier
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// openSSLKeyID is the key identifier openssl gives an EC key: the hash of the
// public key alone, where safe hashes the structure around it as well.
func openSSLKeyID(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	point, err := pub.Bytes()
	if err != nil {
		t.Fatalf("encode the public key: %v", err)
	}
	sum := sha1.Sum(point) // #nosec G401 - the usual derivation of a key identifier
	return sum[:]
}

// importCertificate signs template with parent, or with itself when parent is
// nil, and stores the result the way an imported certificate is stored: the
// certificate and its key, and nothing else.
func importCertificate(t *testing.T, template *x509.Certificate, parent *X509) *Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	if template.SerialNumber == nil {
		template.SerialNumber = big.NewInt(77)
	}
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(10 * 24 * time.Hour)
	template.SubjectKeyId = openSSLKeyID(t, &key.PublicKey)

	issuer, signer := template, any(key)
	if parent != nil {
		issuer, signer = parent.Certificate, parent.PrivateKey
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}
	keyPEM, err := marshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatalf("marshal the key: %v", err)
	}

	s := NewSecret()
	for k, v := range map[string]string{
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})),
		"key":         keyPEM,
	} {
		if err := s.Set(k, v, false); err != nil {
			t.Fatalf("set %s: %v", k, err)
		}
	}
	return s
}

// caTemplate describes a CA with the key usages given.
func caTemplate(cn string, usage x509.KeyUsage) *x509.Certificate {
	t := &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: usage}
	t.Subject.CommonName = cn
	return t
}

// parseX509 reads a secret as a certificate with its key.
func parseX509(t *testing.T, s *Secret) *X509 {
	t.Helper()
	x, err := s.X509(true)
	if err != nil {
		t.Fatalf("parse the certificate: %v", err)
	}
	return x
}

// signedForm parses what signing left behind, which is what gets stored.
func signedForm(t *testing.T, x *X509) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(x.Certificate.Raw)
	if err != nil {
		t.Fatalf("parse the signed certificate: %v", err)
	}
	return c
}
