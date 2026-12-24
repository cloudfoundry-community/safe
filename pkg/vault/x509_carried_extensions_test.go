package vault

// Go writes the extensions it has fields for and ignores the rest, so a
// certificate from elsewhere came out of a renewal without them.

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/url"
	"testing"
	"time"
)

func extensionsByID(c *x509.Certificate) map[string][]pkix.Extension {
	found := map[string][]pkix.Extension{}
	for _, e := range c.Extensions {
		found[e.Id.String()] = append(found[e.Id.String()], e)
	}
	return found
}

func TestRenewingKeepsExtensionsGoDoesNotKnow(t *testing.T) {
	t.Parallel()
	mustStaple := pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24},
		Value: []byte{0x30, 0x03, 0x02, 0x01, 0x05},
	}
	private := pkix.Extension{
		Id:       asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
		Critical: true,
		Value:    []byte{0x04, 0x01, 0x2a},
	}
	//Statements about the key or the signature the certificate had, which
	// are not true of the one it gets.
	outdated := []asn1.ObjectIdentifier{
		{2, 5, 29, 16},
		{2, 5, 29, 72},
		{2, 5, 29, 73},
		{2, 5, 29, 74},
		{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2},
		{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3},
		{1, 3, 6, 1, 4, 1, 311, 21, 1},
		{1, 3, 6, 1, 4, 1, 311, 21, 2},
	}

	ca := parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
	//One of everything Go does write, to see that none of it is doubled.
	template := &x509.Certificate{
		KeyUsage:                    x509.KeyUsageDigitalSignature,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		DNSNames:                    []string{"old.example.com"},
		URIs:                        []*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/old"}},
		OCSPServer:                  []string{"http://ocsp.example.com"},
		IssuingCertificateURL:       []string{"http://ca.example.com/ca.crt"},
		CRLDistributionPoints:       []string{"http://ca.example.com/ca.crl"},
		PermittedDNSDomains:         []string{"example.com"},
		PermittedDNSDomainsCritical: true,
		ExtraExtensions:             []pkix.Extension{mustStaple, private},
	}
	policy, err := x509.OIDFromInts([]uint64{1, 2, 3, 4})
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	template.Policies = []x509.OID{policy}
	template.Subject.CommonName = "leaf"
	for _, id := range outdated {
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: id, Value: []byte{0x05, 0x00}})
	}
	leaf := parseX509(t, importCertificate(t, template, ca))
	before := extensionsByID(leaf.Certificate)
	for _, id := range outdated {
		if len(before[id.String()]) != 1 {
			t.Fatalf("extension %s was not there to begin with", id)
		}
		delete(before, id.String())
	}

	//Twice, as when another writer gets in between and it is signed again.
	for range 2 {
		if err := ca.Sign(leaf, time.Hour); err != nil {
			t.Fatalf("renew: %v", err)
		}
		after := extensionsByID(signedForm(t, leaf))
		for _, want := range []pkix.Extension{mustStaple, private} {
			got := after[want.Id.String()]
			if len(got) != 1 || got[0].Critical != want.Critical || !bytes.Equal(got[0].Value, want.Value) {
				t.Errorf("extension %s is %v after the renewal, want %v", want.Id, got, want)
			}
		}
		for _, id := range outdated {
			if len(after[id.String()]) != 0 {
				t.Errorf("extension %s was carried over to a certificate it does not describe", id)
			}
		}
		for id := range before {
			if len(after[id]) != 1 {
				t.Errorf("extension %s appears %d times, want once", id, len(after[id]))
			}
		}
	}
}
