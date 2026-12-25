package cli

// Some extensions say something about the CA that issued a certificate, or
// repeat what its key usages say. They are only worth keeping for as long as
// that is still true.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os/exec"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

var (
	netscapeCertType = pkix.Extension{
		Id:    asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 1},
		Value: []byte{0x03, 0x02, 0x06, 0x40}, // a TLS server
	}
	authorityInfoAccessID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	crlPointsID           = asn1.ObjectIdentifier{2, 5, 29, 31}
)

// describesTheIssuer is what a certificate can say about the CA it is from:
// two extensions that Go writes and two that it does not know.
func describesTheIssuer(t *testing.T, template *x509.Certificate) (ids []asn1.ObjectIdentifier) {
	t.Helper()
	template.OCSPServer = []string{"http://old.example.com/ocsp"}
	template.IssuingCertificateURL = []string{"http://old.example.com/ca.crt"}
	template.CRLDistributionPoints = []string{"http://old.example.com/ca.crl"}
	issuerName := alternativeNames(t, false, dnsAltName("old.example.com"))
	issuerName.Id = asn1.ObjectIdentifier{2, 5, 29, 18}
	url := "http://old.example.com/delta.crl"
	fullName, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(url)})
	if err != nil {
		t.Fatalf("marshal the address: %v", err)
	}
	freshest := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 46}, Value: fullName}
	for _, tag := range []int{0, 0} {
		freshest.Value, err = asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: freshest.Value})
		if err != nil {
			t.Fatalf("marshal the distribution point: %v", err)
		}
	}
	for range 2 {
		freshest.Value, err = asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: freshest.Value})
		if err != nil {
			t.Fatalf("marshal the distribution point: %v", err)
		}
	}
	template.ExtraExtensions = append(template.ExtraExtensions, issuerName, freshest)
	return []asn1.ObjectIdentifier{authorityInfoAccessID, crlPointsID, issuerName.Id, freshest.Id}
}

// storeFrom stores a certificate made from template with a new key and signed
// by parent.
func storeFrom(t *testing.T, fv *cliFakeVault, path string, template *x509.Certificate, parent *vault.X509) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	template.SerialNumber = big.NewInt(77)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(10 * 24 * time.Hour)
	raw, err := x509.CreateCertificate(rand.Reader, template, issued(t, parent), &key.PublicKey, parent.PrivateKey)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}
	storeCert(t, fv, path, &vault.X509{Certificate: &x509.Certificate{Raw: raw}, PrivateKey: key})
}

func TestSigningAgainAndWhatDescribesTheIssuer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		signedBy   string
		selfSigned bool // to begin with
		subject    string
		keeps      bool
	}{
		{"under the same CA", "secret/old", false, "", true},
		{"under the same CA with a new subject", "secret/old", false, "cn=renamed", true},
		{"under another CA", "secret/new", false, "", false},
		{"by itself instead of a CA", "secret/leaf", false, "", false},
		{"by itself as before", "", true, "", true},
		{"by itself with a new subject", "", true, "cn=renamed", true},
		{"under a CA instead of by itself", "secret/new", true, "", false},
	} {
		for _, op := range signAgainCommands {
			t.Run(op.name+" "+tc.name, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				oldCA, newCA := newECCA(t, "old"), newECCA(t, "new")
				storeCert(t, fv, "secret/old", oldCA)
				storeCert(t, fv, "secret/new", newCA)
				template := &x509.Certificate{}
				template.Subject.CommonName = "leaf"
				ids := describesTheIssuer(t, template)
				if tc.selfSigned {
					fv.set("secret/leaf", importedCert(t, template))
				} else {
					storeFrom(t, fv, "secret/leaf", template, oldCA)
				}
				before, err := readStoredX509(t, fv, "secret/leaf")
				if err != nil {
					t.Fatalf("read the certificate: %v", err)
				}

				c := newX509CLI(t)
				c.opt.X509.Renew.Subject, c.opt.X509.Reissue.Subject = tc.subject, tc.subject
				captureStdout(t, func() { captureStderr(t, func() { err = op.run(c, tc.signedBy, "secret/leaf") }) })
				if err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				after, err := readStoredX509(t, fv, "secret/leaf")
				if err != nil {
					t.Fatalf("read the result: %v", err)
				}
				for _, id := range ids {
					was, is := extensionsWithID(before.Certificate, id), extensionsWithID(after.Certificate, id)
					if len(was) != 1 {
						t.Fatalf("extension %s was there %d times to begin with", id, len(was))
					}
					switch {
					case !tc.keeps && len(is) != 0:
						t.Errorf("extension %s still describes the CA it came from", id)
					case tc.keeps && (len(is) != 1 || !bytes.Equal(is[0].Value, was[0].Value)):
						t.Errorf("extension %s = %v, want %v", id, is, was)
					}
				}
			})
		}
	}
}

// Which CA signs is settled when it is read for the save. One that has become
// another by then takes the statements about the first with it.
func TestWhatDescribesTheIssuerGoesByTheCAThatSigned(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	oldCA, newCA := newECCA(t, "old"), newECCA(t, "new")
	template := &x509.Certificate{}
	template.Subject.CommonName = "leaf"
	ids := describesTheIssuer(t, template)
	storeFrom(t, fv, "secret/leaf", template, oldCA)
	leaf, err := readStoredX509WithKey(t, fv, "secret/leaf")
	if err != nil {
		t.Fatalf("read the certificate: %v", err)
	}
	for _, attempt := range []struct {
		ca   *vault.X509
		want int
	}{{oldCA, 1}, {newCA, 0}, {oldCA, 1}} {
		signer := *attempt.ca
		signer.Certificate = issued(t, attempt.ca)
		if err := signer.Sign(leaf, time.Hour); err != nil {
			t.Fatalf("sign: %v", err)
		}
		for _, id := range ids {
			if got := len(extensionsWithID(issued(t, leaf), id)); got != attempt.want {
				t.Errorf("signed by %s, extension %s appears %d times, want %d", signer.Subject(), id, got, attempt.want)
			}
		}
	}
}

func TestNewKeyUsagesReplaceTheNetscapeCertificateType(t *testing.T) {
	for _, tc := range []struct {
		name   string
		usages []string
		want   int
	}{
		{"with other usages", []string{"client_auth", "digital_signature"}, 0},
		{"with the same usages", []string{"server_auth", "client_auth", "digital_signature"}, 0},
		{"with none", []string{"no"}, 0},
		{"without --key-usage", nil, 1},
	} {
		for _, op := range signAgainCommands {
			t.Run(op.name+" "+tc.name, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				ca := newECCA(t, "ca")
				storeCert(t, fv, "secret/ca", ca)
				template := &x509.Certificate{
					KeyUsage:        x509.KeyUsageDigitalSignature,
					ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
					ExtraExtensions: []pkix.Extension{netscapeCertType},
				}
				template.Subject.CommonName = "leaf"
				storeFrom(t, fv, "secret/leaf", template, ca)

				c := newX509CLI(t)
				c.opt.X509.Renew.KeyUsage, c.opt.X509.Reissue.KeyUsage = tc.usages, tc.usages
				var err error
				captureStdout(t, func() { err = op.run(c, "secret/ca", "secret/leaf") })
				if err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				after, err := readStoredX509(t, fv, "secret/leaf")
				if err != nil {
					t.Fatalf("read the result: %v", err)
				}
				if got := len(extensionsWithID(after.Certificate, netscapeCertType.Id)); got != tc.want {
					t.Errorf("the Netscape certificate type appears %d times, want %d", got, tc.want)
				}

				openssl, err := exec.LookPath("openssl")
				if err != nil || tc.want != 0 {
					return
				}
				out, err := exec.Command(openssl, "verify", "-purpose", "sslclient", // #nosec G204 -- openssl on files this test wrote
					"-CAfile", writePEM(t, "ca.pem", issued(t, ca)), writePEM(t, "leaf.pem", after.Certificate)).CombinedOutput()
				if err != nil {
					t.Errorf("openssl verify as a TLS client: %v\n%s", err, out)
				}
			})
		}
	}
}
