package vault

// A CA put into the Vault by hand has no serial counter, and what it numbered
// before it came here is not known. Counting up from one would hand out
// numbers it has very likely used, and revoking one certificate would revoke
// the other that shares its number.

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestImportedCADoesNotCountFromOne(t *testing.T) {
	t.Parallel()
	usage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	first := map[string]bool{}
	for range 3 {
		stored, err := parseX509(t, importCertificate(t, caTemplate("root", usage), nil)).Secret(false)
		if err != nil {
			t.Fatalf("save the CA: %v", err)
		}

		ca := parseX509(t, stored)
		if ca.Serial.BitLen() < 64 || ca.Serial.BitLen() > 128 {
			t.Errorf("the counter starts at %x, want a random number of up to 128 bits", ca.Serial)
		}
		if first[ca.Serial.Text(16)] {
			t.Errorf("two CAs start counting at %x", ca.Serial)
		}
		first[ca.Serial.Text(16)] = true

		//From there on it counts, and saving the CA again keeps its place.
		start := ca.Serial.Text(16)
		again, err := ca.Secret(false)
		if err != nil {
			t.Fatalf("save the CA again: %v", err)
		}
		if got := again.Get("serial"); got != start {
			t.Errorf("saving the CA moved its counter from %s to %s", start, got)
		}
		leaf := parseX509(t, importCertificate(t, &x509.Certificate{}, nil))
		if err := ca.Sign(leaf, time.Hour); err != nil {
			t.Fatalf("sign: %v", err)
		}
		if signedForm(t, leaf).SerialNumber.Cmp(ca.Serial) != 0 || ca.Serial.Text(16) == start {
			t.Errorf("the certificate got serial %x from a counter at %s", leaf.Certificate.SerialNumber, start)
		}
	}
}

// A CA safe makes has issued nothing, so its numbers stay short.
func TestNewCAStillCountsFromOne(t *testing.T) {
	t.Parallel()
	ca := parseX509(t, importCertificate(t, caTemplate("root", x509.KeyUsageCertSign|x509.KeyUsageCRLSign), nil))
	ca.MakeCA()
	stored, err := ca.Secret(false)
	if err != nil {
		t.Fatalf("save the CA: %v", err)
	}
	if got := stored.Get("serial"); got != "1" {
		t.Errorf("serial = %s, want 1", got)
	}
}
