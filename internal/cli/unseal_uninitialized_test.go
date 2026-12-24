package cli

// A Vault that was never initialized has no unseal keys to ask for.
//
// captureStdout mutates os.Stdout — do NOT add t.Parallel to any test in
// this file.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCmdUnseal_ReportsAnUninitializedVault(t *testing.T) {
	isolateHome(t)
	var changes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			changes.Add(1)
		}
		switch r.URL.Path {
		case "/v1/sys/health":
			w.WriteHeader(http.StatusNotImplemented)
			_, _ = w.Write([]byte(`{"initialized":false,"sealed":true}`))
		case "/v1/sys/seal-status":
			_, _ = w.Write([]byte(`{"type":"shamir","initialized":false,"sealed":true,"t":0,"n":0,"progress":0}`))
		case "/v1/sys/init":
			_, _ = w.Write([]byte(`{"initialized":false}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["Vault is not initialized"]}`))
		}
	}))
	t.Cleanup(srv.Close)
	writeSaferc(t, "version: 1\ncurrent: alpha\nvaults:\n  alpha:\n    url: "+srv.URL+"\n    token: t\n")

	var err error
	out := captureStdout(t, func() {
		err = newTestCLI(t).cmdUnseal("unseal")
	})
	if err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Errorf("got error %v, want one that says the Vault is not initialized", err)
	}
	if out != "" {
		t.Errorf("expected nothing on stdout, got:\n%s", out)
	}
	if n := changes.Load(); n != 0 {
		t.Errorf("sent %d requests that change a Vault, want none", n)
	}
}
