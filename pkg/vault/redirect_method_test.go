package vault_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

const redirectTestToken = "a-token-that-must-stay-secret"

// newRedirectedVault returns a Vault addressed through a front end that answers
// every request with code and the same path on the fake's own address.
func newRedirectedVault(t *testing.T, code int) (v *vault.Vault, fv *fakeVault, target string) {
	t.Helper()
	fv = newFakeVault()
	backend := httptest.NewServer(fv)
	t.Cleanup(backend.Close)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, backend.URL+r.URL.RequestURI(), code)
	}))
	t.Cleanup(front.Close)

	v, err := vault.NewVault(vault.VaultConfig{URL: front.URL, Token: redirectTestToken})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v, fv, backend.URL
}

// Following a 301, 302, or 303 turns a write into a GET of the same path, which
// succeeds without having written anything.
func TestWritesRefuseARedirectThatChangesTheMethod(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther} {
		for name, op := range map[string]func(*vault.Vault) error{
			"write": func(v *vault.Vault) error {
				s := vault.NewSecret()
				if err := s.Set("k", "new", false); err != nil {
					return err
				}
				return v.Write("secret/a", s)
			},
			"delete": func(v *vault.Vault) error { return v.Client().DestroyAll("secret/a") },
		} {
			t.Run(http.StatusText(code)+" "+name, func(t *testing.T) {
				v, fv, target := newRedirectedVault(t, code)
				fv.set("secret/a", map[string]string{"k": "old"})

				err := op(v)
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				if !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), target) {
					t.Errorf("the error does not name the redirect target %s: %v", target, err)
				}
				if strings.Contains(err.Error(), redirectTestToken) {
					t.Error("the error contains the token")
				}
				if got := mustGetSecret(t, fv, "secret/a")["k"]; got != "old" {
					t.Errorf("k = %q, want it untouched as %q", got, "old")
				}
			})
		}
	}
}

// A redirect that keeps the method is how a Vault standby sends a client to the
// active node, and a redirected read is still a read.
func TestRedirectsThatKeepTheMethodAreFollowed(t *testing.T) {
	v, fv, _ := newRedirectedVault(t, http.StatusTemporaryRedirect)
	s := vault.NewSecret()
	if err := s.Set("k", "new", false); err != nil {
		t.Fatal(err)
	}
	if err := v.Write("secret/a", s); err != nil {
		t.Fatalf("Write through a 307: %v", err)
	}
	if got := mustGetSecret(t, fv, "secret/a")["k"]; got != "new" {
		t.Errorf("k = %q, want %q", got, "new")
	}

	v, fv, _ = newRedirectedVault(t, http.StatusMovedPermanently)
	fv.set("secret/a", map[string]string{"k": "old"})
	got, err := v.Read("secret/a")
	if err != nil {
		t.Fatalf("Read through a 301: %v", err)
	}
	if got.Get("k") != "old" {
		t.Errorf("k = %q, want %q", got.Get("k"), "old")
	}
}
