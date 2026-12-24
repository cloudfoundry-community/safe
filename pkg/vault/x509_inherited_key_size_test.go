package vault

// Reissuing without --bits keeps the size of the key being replaced. The list
// of sizes safe offers is about what somebody may ask for, and holding an
// imported certificate to it refused the reissue over a flag nobody passed.

import (
	"crypto/rsa"
	"math/big"
	"strings"
	"testing"
)

// rsaKeyOfSize builds a key whose modulus has the size named, which is all
// that resolving a spec looks at.
func rsaKeyOfSize(bits int) *rsa.PrivateKey {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: 65537}}
}

func TestResolveKeySpecKeepsAnInheritedRSASize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		existing int
		bits     int
		want     int // zero when the size is to be refused
	}{
		{"inherited 3072", 3072, 0, 3072},
		{"inherited 8192", 8192, 0, 8192},
		{"inherited 1024", 1024, 0, 1024},
		{"inherited 1536", 1536, 0, 0},
		{"asked for 3072", 3072, 3072, 0},
		{"asked for 4096 over 3072", 3072, 4096, 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			spec, err := ResolveKeySpec("", tc.bits, "", rsaKeyOfSize(tc.existing))
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "RSA key strength must be one of") {
					t.Fatalf("got %+v, %v; want the size refused", spec, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolving the key: %v", err)
			}
			if spec.Algorithm != "rsa" || spec.Bits != tc.want {
				t.Errorf("got %s, want %d-bit RSA", spec.Describe(), tc.want)
			}
		})
	}
}
