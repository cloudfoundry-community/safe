package cli

// The fake Vault refuses a few kinds of request on its own. The tests that
// need others refused, such as a version 2 data read or write, put this
// handler in front of it.

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
)

// denyRequests puts a server in front of fv that answers 403 to every request
// whose "METHOD /path[?query]" line matches pattern and hands fv the rest, and
// points VAULT_ADDR at it.
func denyRequests(t *testing.T, fv *cliFakeVault, pattern string) {
	t.Helper()
	denied := regexp.MustCompile(pattern)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if denied.MatchString(r.Method + " " + r.URL.RequestURI()) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		fv.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VAULT_ADDR", srv.URL)
}
