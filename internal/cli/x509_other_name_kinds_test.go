package cli

// Go reads four kinds of alternative names. A certificate can have others,
// such as the user principal name that Windows logs somebody in by, and they
// have to survive a renewal that does not say what the names are to be.

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

var subjectAltNameID = asn1.ObjectIdentifier{2, 5, 29, 17}

// alternativeNames is the extension with the names given, which are encoded
// already.
func alternativeNames(t *testing.T, critical bool, names ...[]byte) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(names, nil)})
	if err != nil {
		t.Fatalf("marshal the names: %v", err)
	}
	return pkix.Extension{Id: subjectAltNameID, Critical: critical, Value: value}
}

func dnsAltName(name string) []byte {
	return append([]byte{0x82, byte(len(name))}, name...)
}

// userPrincipalName is an otherName of the kind Microsoft defines.
func userPrincipalName(t *testing.T, name string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(struct {
		ID    asn1.ObjectIdentifier
		Value string `asn1:"utf8,explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, name}, "tag:0")
	if err != nil {
		t.Fatalf("marshal the name: %v", err)
	}
	return b
}

func extensionsWithID(c *x509.Certificate, id asn1.ObjectIdentifier) []pkix.Extension {
	var found []pkix.Extension
	for _, e := range c.Extensions {
		if e.Id.Equal(id) {
			found = append(found, e)
		}
	}
	return found
}

func TestSigningAgainAndOtherKindsOfNames(t *testing.T) {
	registeredID := []byte{0x88, 0x02, 0x2a, 0x03}
	mixed := alternativeNames(t, false, userPrincipalName(t, "someone@example.com"), dnsAltName("old.example.com"), registeredID)
	only := alternativeNames(t, true, userPrincipalName(t, "someone@example.com"))
	plain := alternativeNames(t, false, dnsAltName("old.example.com"))
	replaced := alternativeNames(t, false, dnsAltName("new.example.com"))

	for _, tc := range []struct {
		name  string
		names pkix.Extension
		give  []string
		want  pkix.Extension
		warns string
	}{
		{"kept beside a DNS name", mixed, nil, mixed, ""},
		{"kept on their own", only, nil, only, ""},
		{"replaced beside a DNS name", mixed, []string{"new.example.com"}, replaced, "otherName, registeredID"},
		{"replaced on their own", only, []string{"new.example.com"}, replaced, "otherName"},
		{"not there", plain, nil, plain, ""},
		{"not there to be replaced", plain, []string{"new.example.com"}, replaced, ""},
	} {
		for _, op := range []struct {
			name string
			run  func(c *CLI) error
		}{
			{"renew", func(c *CLI) error {
				c.opt.X509.Renew.Name = tc.give
				return c.cmdX509Renew("x509 renew", "secret/a")
			}},
			{"reissue", func(c *CLI) error {
				c.opt.X509.Reissue.Name = tc.give
				return c.cmdX509Reissue("x509 reissue", "secret/a")
			}},
		} {
			t.Run(op.name+" "+tc.name, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				template := &x509.Certificate{ExtraExtensions: []pkix.Extension{tc.names}}
				template.Subject.CommonName = "a"
				fv.set("secret/a", importedCert(t, template))

				var err error
				var stderr string
				captureStdout(t, func() { stderr = captureStderr(t, func() { err = op.run(newX509CLI(t)) }) })
				if err != nil {
					t.Fatalf("%s: %v", op.name, err)
				}
				if tc.warns == "" && stderr != "" {
					t.Errorf("standard error = %q, want nothing", stderr)
				}
				if !strings.Contains(stderr, tc.warns) {
					t.Errorf("standard error = %q, want it to name %s", stderr, tc.warns)
				}
				x, err := readStoredX509(t, fv, "secret/a")
				if err != nil {
					t.Fatalf("read the result: %v", err)
				}
				got := extensionsWithID(x.Certificate, subjectAltNameID)
				if len(got) != 1 || got[0].Critical != tc.want.Critical || !bytes.Equal(got[0].Value, tc.want.Value) {
					t.Errorf("alternative names = %v, want %v", got, tc.want)
				}
			})
		}
	}
}
