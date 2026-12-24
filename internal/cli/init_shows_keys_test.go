package cli

// Vault hands out the unseal keys and the root token once, in its answer to
// init. safe has to show them before it does anything else that can fail.
//
// captureStdout mutates os.Stdout — do NOT add t.Parallel to any test in
// this file.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Authenticating with the new token can end the process: here the CA bundle
// goes away while the Vault is initializing, and it is read again after.
func TestInitShowsKeysAndTokenWhenReconnectingFails(t *testing.T) {
	for name, args := range map[string][]string{
		"text": {"init", "--single"},
		"json": {"init", "--single", "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(bundle, []byte("no certificates in here\n"), 0600); err != nil {
				t.Fatalf("writing the CA bundle: %v", err)
			}
			fake := newSealFake(t, true)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/sys/init" {
					_ = os.Remove(bundle)
				}
				fake.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)

			cmd := exec.Command(safeBinary(t), args...)
			cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "SAFE_TARGET=",
				"VAULT_ADDR="+srv.URL, "VAULT_TOKEN=", "VAULT_CACERT="+bundle)
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err == nil {
				t.Errorf("safe init succeeded although it could not reconnect")
			}
			if !strings.Contains(stderr.String(), "could not read CA certificates") {
				t.Errorf("expected the reconnect failure on stderr, got:\n%s", stderr.String())
			}
			for _, want := range []string{"seal-key", "root-token"} {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("%s was never shown; stdout:\n%s", want, stdout.String())
				}
			}
		})
	}
}

func TestCmdInit_ShowsKeysWhenTheRootTokenIsMissing(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		isolateHome(t)
		fake := newSealFake(t, true)
		fake.rootToken = ""
		t.Setenv("VAULT_ADDR", fake.url)
		c := newTestCLI(t)
		c.opt.Init.Single = true
		c.opt.Init.JSON = asJSON

		var err error
		out := captureStdout(t, func() {
			err = c.cmdInit("init")
		})
		if err == nil || !strings.Contains(err.Error(), "token was nil") {
			t.Errorf("json=%v: got error %v, want the missing-token error", asJSON, err)
		}
		if !strings.Contains(out, "seal-key") {
			t.Errorf("json=%v: the unseal key was never shown; stdout:\n%s", asJSON, out)
		}
	}
}
