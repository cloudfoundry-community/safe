package cli

// A secret that holds a certificate may hold other things too: a passphrase,
// a note on who to ask. Saving the certificate used to write a secret with
// nothing else in it, and on a KV v1 mount that was the end of them.

import (
	"crypto/x509"
	"testing"
)

func TestSavingACertificateKeepsTheOtherAttributes(t *testing.T) {
	for _, tc := range caCommands {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			storeImportedCA(t, fv, importedCA(t, "ca", x509.KeyUsageCertSign|x509.KeyUsageCRLSign))
			for _, path := range []string{"secret/ca", "secret/leaf"} {
				attributes := fv.get(path)
				attributes["note"] = "about " + path
				fv.set(path, attributes)
			}
			before := fv.get("secret/ca")

			var err error
			captureStdout(t, func() { err = tc.run(newX509CLI(t)) })
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			for _, path := range []string{"secret/ca", "secret/leaf"} {
				if got := fv.get(path)["note"]; got != "about "+path {
					t.Errorf("the note at %s is %q afterwards", path, got)
				}
			}
			if fv.get("secret/ca")["crl"] == before["crl"] {
				t.Error("the CA was not saved, so this shows nothing")
			}
		})
	}
}

// Issuing is documented to replace what is at its destination.
func TestIssuingReplacesItsDestination(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/new", map[string]string{"note": "from before"})
	c := newX509CLI(t)
	c.opt.X509.Issue.Name = []string{"new.example.com"}
	c.opt.X509.Issue.Type = "ed25519"
	if err := c.cmdX509Issue("x509 issue", "secret/new"); err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, kept := fv.get("secret/new")["note"]; kept {
		t.Error("the note survived a replacement")
	}
}
