package vault

// Go has fields for some kinds of name constraints and none for the rest, so a
// CA limited by the others came out of a renewal free to issue for any name.

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// der marshals v, which may itself hold what der returned.
func der(t *testing.T, v any, params string) asn1.RawValue {
	t.Helper()
	b, err := asn1.MarshalWithParams(v, params)
	if err != nil {
		t.Fatalf("marshal %v: %v", v, err)
	}
	return asn1.RawValue{FullBytes: b}
}

// implicit is a context-specific element holding content.
func implicit(tag int, constructed bool, content ...asn1.RawValue) asn1.RawValue {
	var b []byte
	for _, c := range content {
		if len(c.FullBytes) > 0 {
			b = append(b, c.FullBytes...)
		} else {
			b = append(b, c.Bytes...)
		}
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: constructed, Bytes: b}
}

// directoryName is a name of that kind for an organization.
func directoryName(t *testing.T, organization string) asn1.RawValue {
	t.Helper()
	return implicit(4, true, der(t, pkix.Name{Organization: []string{organization}}.ToRDNSequence(), ""))
}

func dnsName(name string) asn1.RawValue {
	return implicit(2, false, asn1.RawValue{Bytes: []byte(name)})
}

// nameConstraints is the extension with one subtree for each name.
func nameConstraints(t *testing.T, critical bool, permitted, excluded []asn1.RawValue) pkix.Extension {
	t.Helper()
	var lists []asn1.RawValue
	for tag, names := range [][]asn1.RawValue{permitted, excluded} {
		var subtrees []asn1.RawValue
		for _, name := range names {
			subtrees = append(subtrees, der(t, []asn1.RawValue{name}, ""))
		}
		if len(subtrees) > 0 {
			lists = append(lists, der(t, implicit(tag, true, subtrees...), ""))
		}
	}
	return pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 30},
		Critical: critical,
		Value:    der(t, lists, "").FullBytes,
	}
}

func TestRenewingACAKeepsItsNameConstraints(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		constraint pkix.Extension
	}{
		{"on directory names", nameConstraints(t, true, []asn1.RawValue{directoryName(t, "Acme")}, nil)},
		{"that are not critical", nameConstraints(t, false, []asn1.RawValue{directoryName(t, "Acme")}, nil)},
		{"on names Go knows and others", nameConstraints(t, true,
			[]asn1.RawValue{directoryName(t, "Acme"), dnsName("example.com")},
			[]asn1.RawValue{dnsName("secret.example.com"), directoryName(t, "Evil"), implicit(8, false, asn1.RawValue{Bytes: []byte{0x2a, 0x03}})})},
		{"on DNS names", nameConstraints(t, true, []asn1.RawValue{dnsName("example.com")}, nil)},
	} {
		for _, by := range []string{"itself", "another CA"} {
			t.Run(tc.name+", signed by "+by, func(t *testing.T) {
				t.Parallel()
				template := caTemplate("constrained", x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
				template.ExtraExtensions = []pkix.Extension{tc.constraint}
				ca := parseX509(t, importCertificate(t, template, nil))
				signer := ca
				if by != "itself" {
					signer = parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
				}

				//Twice, as when another writer gets in between.
				for range 2 {
					if err := signer.Sign(ca, time.Hour); err != nil {
						t.Fatalf("renew: %v", err)
					}
					got := extensionsByID(signedForm(t, ca))["2.5.29.30"]
					if len(got) != 1 || got[0].Critical != tc.constraint.Critical || !bytes.Equal(got[0].Value, tc.constraint.Value) {
						t.Errorf("name constraints = %v, want %v", got, tc.constraint)
					}
				}
			})
		}
	}
}

// The point of a constraint is what a client makes of it, and Go leaves the
// ones on directory names to somebody else.
func TestARenewedCAStillCannotIssueOutsideItsConstraints(t *testing.T) {
	t.Parallel()
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("there is no openssl to ask")
	}
	template := caTemplate("constrained", x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	template.ExtraExtensions = []pkix.Extension{nameConstraints(t, true, []asn1.RawValue{directoryName(t, "Acme")}, nil)}
	ca := parseX509(t, importCertificate(t, template, nil))
	if err := ca.Sign(ca, time.Hour); err != nil {
		t.Fatalf("renew: %v", err)
	}

	dir := t.TempDir()
	write := func(name string, x *X509) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.Certificate.Raw}), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		return path
	}
	caFile := write("ca.pem", ca)
	for _, tc := range []struct {
		organization string
		accepted     bool
	}{{"Acme", true}, {"Evil", false}} {
		leaf := &x509.Certificate{}
		leaf.Subject.Organization = []string{tc.organization}
		x := parseX509(t, importCertificate(t, leaf, ca))
		out, err := exec.Command(openssl, "verify", "-CAfile", caFile, write(tc.organization+".pem", x)).CombinedOutput() // #nosec G204 -- openssl on files this test wrote
		if (err == nil) != tc.accepted {
			t.Errorf("openssl verify for %s: %v, want accepted = %v\n%s", tc.organization, err, tc.accepted, out)
		}
		if !tc.accepted && !strings.Contains(string(out), "permitted subtree violation") {
			t.Errorf("rejected for another reason: %s", out)
		}
	}
}
