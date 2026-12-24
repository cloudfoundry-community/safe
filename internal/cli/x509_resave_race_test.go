package cli

// Renewing or reissuing a CA reads it, signs it again, and writes it back.
// What another process does to it in the meantime -- a revocation, a serial
// number handed out, a renewal of its own -- must not be undone by the write.

import (
	"bytes"
	"crypto/elliptic"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// resaveCommands are the two commands that write back the certificate they
// were given.
var resaveCommands = []struct {
	name string
	run  func(t *testing.T, path string) error
}{
	{"renew", func(t *testing.T, path string) (err error) {
		c := newX509CLI(t)
		captureStdout(t, func() { err = c.cmdX509Renew("x509 renew", path) })
		return err
	}},
	{"reissue", func(t *testing.T, path string) (err error) {
		c := newX509CLI(t)
		captureStdout(t, func() { err = c.cmdX509Reissue("x509 reissue", path) })
		return err
	}},
}

// newECIntermediate builds an EC certificate authority signed by parent.
func newECIntermediate(t *testing.T, parent *vault.X509, cn string) *vault.X509 {
	t.Helper()
	inter, err := vault.NewCertificate("CN="+cn, []string{cn}, []string{"key_cert_sign", "crl_sign"}, "",
		vault.KeySpec{Algorithm: "ec", Curve: elliptic.P256()})
	if err != nil {
		t.Fatalf("NewCertificate(%s): %v", cn, err)
	}
	inter.MakeCA()
	if err := parent.Sign(inter, 24*time.Hour); err != nil {
		t.Fatalf("sign %s: %v", cn, err)
	}
	return inter
}

func TestResavingACAKeepsWhatHappenedMeanwhile(t *testing.T) {
	for _, op := range resaveCommands {
		for _, target := range []struct{ name, path string }{
			{"a self-signed CA", "secret/ca"},
			{"an intermediate CA", "secret/inter"},
		} {
			//The first read is where the command starts from and the second
			// is the one its write is checked against, so a change after
			// that one has to be found out by the write.
			for _, read := range []struct {
				name string
				n    int
			}{{"early", 1}, {"late", 2}} {
				t.Run(op.name+" "+target.name+" "+read.name, func(t *testing.T) {
					isolateHome(t)
					fv := newCLIFakeV2(t)
					root := newECCA(t, "root")
					inter := newECIntermediate(t, root, "inter")
					storeCertV2(t, fv, "secret/ca", root)
					storeCertV2(t, fv, "secret/inter", inter)
					issuer := root
					if target.path == "secret/inter" {
						issuer = inter
					}
					leaf := newECLeaf(t, issuer, "leaf")

					var serial, number *big.Int
					fv.afterRequest(`^GET /v1/`+strings.Replace(target.path, "/", "/data/", 1)+`(\?.*)?$`, read.n, func() {
						injectConcurrentRevocation(t, fv, target.path, leaf)()
						injectConcurrentIssuance(t, fv, target.path)()
						serial = latestCASerialV2(t, fv, target.path)
						number = latestCRLV2(t, fv, target.path).Number
					})
					before := latestLeafCertV2(t, fv, target.path)
					if err := op.run(t, target.path); err != nil {
						t.Fatalf("%s: %v", op.name, err)
					}

					after := latestLeafCertV2(t, fv, target.path)
					if bytes.Equal(after.Raw, before.Raw) {
						t.Error("the certificate was not replaced")
					}
					if op.name == "renew" != bytes.Equal(after.RawSubjectPublicKeyInfo, before.RawSubjectPublicKeyInfo) {
						t.Errorf("%s left the wrong key in place", op.name)
					}
					revoked := latestCRLV2(t, fv, target.path)
					if n := len(revoked.RevokedCertificateEntries); n != 1 {
						t.Errorf("%d certificates are revoked afterwards, want the 1 revoked meanwhile", n)
					}
					if got := latestCASerialV2(t, fv, target.path); got.Cmp(serial) != 0 {
						t.Errorf("the serial counter is at %s, want %s where the other process left it", got, serial)
					}
					if want := new(big.Int).Add(number, big.NewInt(1)); revoked.Number.Cmp(want) != 0 {
						t.Errorf("the revocation list is number %s, want %s", revoked.Number, want)
					}
					if target.path == "secret/ca" {
						if err := after.CheckSignatureFrom(after); err != nil {
							t.Errorf("the CA does not verify itself: %v", err)
						}
					} else if err := after.CheckSignatureFrom(latestLeafCertV2(t, fv, "secret/ca")); err != nil {
						t.Errorf("the intermediate does not verify: %v", err)
					}
				})
			}
		}
	}
}

// Whoever replaced the certificate first has the better claim to it: ours was
// worked out from one that is gone, and writing it would bring back its key.
func TestResavingRefusesACertificateReplacedMeanwhile(t *testing.T) {
	for _, op := range resaveCommands {
		for _, path := range []string{"secret/ca", "secret/leaf"} {
			t.Run(op.name+" "+path, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFakeV2(t)
				ca := newECCA(t, "root")
				storeCertV2(t, fv, "secret/ca", ca)
				storeCertV2(t, fv, "secret/leaf", newECLeaf(t, ca, "leaf"))
				theirs := newECLeaf(t, ca, "leaf")
				if path == "secret/ca" {
					theirs = newECCA(t, "root")
				}
				fv.afterRequest(`^GET /v1/`+strings.Replace(path, "/", "/data/", 1)+`(\?.*)?$`, 1, func() {
					storeCertV2(t, fv, path, theirs)
				})

				err := op.run(t, path)
				if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "replaced") {
					t.Errorf("error = %v, want it to say that %s was replaced", err, path)
				}
				if !bytes.Equal(latestLeafCertV2(t, fv, path).Raw, theirs.Certificate.Raw) {
					t.Error("the other certificate was overwritten")
				}
			})
		}
	}
}

func TestResavingDoesNotBringBackADeletedCertificate(t *testing.T) {
	for _, op := range resaveCommands {
		t.Run(op.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			storeCertV2(t, fv, "secret/ca", newECCA(t, "root"))
			fv.afterRequest(`^GET /v1/secret/data/ca(\?.*)?$`, 1, func() {
				now := time.Now()
				fv.mu.Lock()
				defer fv.mu.Unlock()
				history := fv.versions["secret/ca"]
				history[len(history)-1].deletedAt = &now
			})
			if err := op.run(t, "secret/ca"); !vault.IsNotFound(err) {
				t.Errorf("error = %v, want not found", err)
			}
			if got := fv.versionStates("secret/ca"); len(got) != 1 {
				t.Errorf("versions = %v, want only the deleted one", got)
			}
		})
	}
}
