package cli

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/rc"
	"github.com/cloudfoundry-community/safe/pkg/yamlenc"
)

// namespaceRecorder serves fv and keeps the namespace header of each request.
type namespaceRecorder struct {
	fv   *cliFakeVault
	mu   sync.Mutex
	seen []string
}

func (n *namespaceRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	n.seen = append(n.seen, strings.Trim(r.Header.Get("X-Vault-Namespace"), "/"))
	n.mu.Unlock()
	n.fv.ServeHTTP(w, r)
}

// namespaces returns the namespaces seen since the last call.
func (n *namespaceRecorder) namespaces() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	seen := n.seen
	n.seen = nil
	return slices.Compact(slices.Sorted(slices.Values(seen)))
}

// Target a has a namespace and CA certificates, and target b has neither.
// Nothing of a may reach b.
func TestAChainedTargetDoesNotInheritThePreviousOne(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/x", map[string]string{"k": "v"})
	a, b := &namespaceRecorder{fv: fv}, &namespaceRecorder{fv: fv}
	srvA, srvB := httptest.NewTLSServer(a), httptest.NewServer(b)
	defer srvA.Close()
	defer srvB.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvA.Certificate().Raw}))

	home := t.TempDir()
	saferc, err := yamlenc.Marshal(rc.Config{Version: 1, Vaults: map[string]*rc.Vault{
		"a": {URL: srvA.URL, Token: "ta", Namespace: "nsA", CACerts: []string{ca}},
		"b": {URL: srvB.URL, Token: "tb"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".saferc"), saferc, 0600); err != nil {
		t.Fatal(err)
	}

	chain := []string{"-T", "a", "get", "secret/x:k", "--", "-T", "b", "get", "secret/x:k"}
	stdout, stderr, status := runIn(t, home, nil, chain...)
	if status != 0 || stdout != "v\nv\n" {
		t.Errorf("status %d, stdout %q, stderr:\n%s", status, stdout, stderr)
	}
	if got := a.namespaces(); !equalStrings(got, []string{"nsA"}) {
		t.Errorf("target a saw namespaces %q, want nsA", got)
	}
	if got := b.namespaces(); !equalStrings(got, []string{""}) {
		t.Errorf("target b saw namespaces %q, want none", got)
	}

	//What the user exported is what comes back, rather than nothing.
	_, stderr, status = runIn(t, home, []string{"VAULT_NAMESPACE=mine"}, chain...)
	if status != 0 {
		t.Errorf("status %d, stderr:\n%s", status, stderr)
	}
	if got := b.namespaces(); !equalStrings(got, []string{"mine"}) {
		t.Errorf("target b saw namespaces %q, want the exported one", got)
	}
}
