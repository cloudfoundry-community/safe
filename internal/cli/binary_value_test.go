package cli

// Vault keeps a value as a JSON string, which cannot hold bytes that are not
// valid UTF-8. Encoding replaced each of them, so a DER certificate stored
// with key@FILE came back as something else, with nothing said about it.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const notUTF8 = "\x30\x82\xff\xfe\x00\x01"

func TestSetRefusesAValueThatIsNotUTF8(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cert.der")
	if err := os.WriteFile(file, []byte(notUTF8), 0600); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{"cert@" + file, "cert@-"} {
		t.Run(arg[:6], func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			withStdin(t, notUTF8)

			c := newTestCLI(t)
			var err error
			stderr := captureStderr(t, func() { err = c.cmdSet("set", "secret/x", arg) })
			if err == nil {
				t.Fatalf("set accepted it and stored %q", fv.get("secret/x")["cert"])
			}
			for _, want := range []string{"UTF-8", "base64"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %q, want it to mention %s", err, want)
				}
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want nothing echoed for a refused value", stderr)
			}
			if kv := fv.get("secret/x"); kv != nil {
				t.Errorf("secret/x = %v, want nothing written", kv)
			}
		})
	}
}

// Anything that is UTF-8 is stored as it is, whatever characters it holds.
func TestSetStoresUTF8Verbatim(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	want := "p\u00e4ss\x00\U0001f511\ufffd\n"
	withStdin(t, want)

	c := newTestCLI(t)
	c.opt.Quiet = true
	if err := c.cmdSet("set", "secret/x", "k@-"); err != nil {
		t.Fatalf("cmdSet: %v", err)
	}
	if got := fv.get("secret/x")["k"]; got != want {
		t.Errorf("stored %q, want %q", got, want)
	}
}
