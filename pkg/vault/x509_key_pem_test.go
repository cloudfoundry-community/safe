package vault

// The key attribute of a certificate somebody else generated holds whatever
// their tool wrote, which is not always one bare PEM block.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// ecParameters is the block `openssl ecparam -genkey' writes ahead of a P-256
// key, naming the curve the key is on.
const ecParameters = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"

func ecKeyPEM(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal the key: %v", err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func TestX509ReadsAKeyThatIsNotOneBareBlock(t *testing.T) {
	t.Parallel()
	key, keyPEM := ecKeyPEM(t)
	cert, err := NewCertificateWithKey("cn=imported", []string{"imported"}, nil, "", key)
	if err != nil {
		t.Fatalf("build a certificate: %v", err)
	}
	if err := cert.Sign(cert, time.Hour); err != nil {
		t.Fatalf("sign the certificate: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate.Raw}))
	_, otherPEM := ecKeyPEM(t)

	for _, tc := range []struct {
		name string
		key  string
		want string // the refusal, or empty when the key is to be read
	}{
		{"bare key", keyPEM, ""},
		{"trailing blank line", keyPEM + "\n", ""},
		{"trailing whitespace", keyPEM + " \r\n\t\n", ""},
		{"curve parameters first", ecParameters + keyPEM, ""},
		{"curve parameters last", keyPEM + ecParameters, ""},
		{"two keys", keyPEM + otherPEM, "contains multiple keys"},
		{"two keys behind parameters", ecParameters + keyPEM + ecParameters + otherPEM, "contains multiple keys"},
		{"nothing but parameters", ecParameters, "failed to decode key PEM block"},
		{"not a key at all", "not a key\n", "failed to decode key PEM block"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := NewSecret()
			for k, v := range map[string]string{"certificate": certPEM, "key": tc.key} {
				if err := s.Set(k, v, false); err != nil {
					t.Fatalf("set %s: %v", k, err)
				}
			}
			got, err := s.X509(true)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("reading the key = %v, want an error naming %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("reading the key: %v", err)
			}
			if !key.Equal(got.PrivateKey) {
				t.Error("the key read back is not the one that was stored")
			}
		})
	}
}
