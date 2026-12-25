package cli

// safe unseal on a Strongbox target acts on every sealed node, and one that
// cannot be unsealed must not keep the others sealed.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeCluster answers for every node of a cluster. Strongbox listens on a
// fixed port, so rather than have real addresses the nodes are reached through
// the proxy settings, and told apart by the host each request names.
type fakeCluster struct {
	mu     sync.Mutex
	sealed map[string]bool
	//refuses maps a node to the paths it answers with an error.
	refuses map[string][]string
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	node, _, _ := strings.Cut(r.Host, ":")

	if slices.Contains(f.refuses[node], r.URL.Path) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"errors":["%s is out of order"]}`, node)
		return
	}
	status := func() {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "shamir", "initialized": true, "sealed": f.sealed[node], "t": 1, "n": 1, "progress": 0,
		})
	}
	switch r.URL.Path {
	case "/strongbox":
		states := map[string]string{}
		for name, sealed := range f.sealed {
			states["http://"+name] = "unsealed"
			if sealed {
				states["http://"+name] = "sealed"
			}
		}
		_ = json.NewEncoder(w).Encode(states)
	case "/v1/sys/health":
		if f.sealed[node] {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{}`))
	case "/v1/sys/seal-status":
		status()
	case "/v1/sys/init":
		_, _ = w.Write([]byte(`{"initialized":true}`))
	case "/v1/sys/unseal":
		var body struct {
			Key string `json:"key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Key == "seal-key" {
			f.sealed[node] = false
		}
		status()
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// unsealCluster runs `safe unseal` against a cluster of three sealed nodes and
// returns the nodes that are still sealed after it.
func unsealCluster(t *testing.T, refuses map[string][]string) (stillSealed []string, stdout, stderr string, err error) {
	t.Helper()
	f := &fakeCluster{
		sealed:  map[string]bool{"one.test": true, "two.test": true, "three.test": true},
		refuses: refuses,
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".saferc"), []byte(
		"version: 1\ncurrent: c\nvaults:\n  c:\n    url: http://one.test\n    token: t\n    strongbox: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(safeBinary(t), "unseal")
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "HTTP_PROXY=" + srv.URL}
	cmd.Stdin = strings.NewReader("seal-key\n")
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()

	f.mu.Lock()
	defer f.mu.Unlock()
	for name, sealed := range f.sealed {
		if sealed {
			stillSealed = append(stillSealed, name)
		}
	}
	slices.Sort(stillSealed)
	return stillSealed, out.String(), errOut.String(), err
}

func TestUnsealTriesEveryNodeBeforeItFails(t *testing.T) {
	unsealing := []string{"/v1/sys/unseal"}
	everything := []string{"/v1/sys/unseal", "/v1/sys/seal-status", "/v1/sys/health"}
	for name, tc := range map[string]struct {
		refuses map[string][]string
		sealed  []string
	}{
		"one node refuses":     {map[string][]string{"two.test": unsealing}, []string{"two.test"}},
		"two nodes refuse":     {map[string][]string{"one.test": unsealing, "two.test": unsealing}, []string{"one.test", "two.test"}},
		"two nodes are broken": {map[string][]string{"one.test": everything, "two.test": everything}, []string{"one.test", "two.test"}},
		"all nodes are broken": {map[string][]string{"one.test": everything, "two.test": everything, "three.test": everything}, []string{"one.test", "three.test", "two.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			sealed, stdout, stderr, err := unsealCluster(t, tc.refuses)
			if err == nil {
				t.Errorf("safe unseal succeeded\n%s%s", stdout, stderr)
			}
			if !slices.Equal(sealed, tc.sealed) {
				t.Errorf("still sealed: %v, want only %v", sealed, tc.sealed)
			}
			for _, node := range []string{"one.test", "two.test", "three.test"} {
				// The server's own words have to survive on the line that
				// names the node.
				want := fmt.Sprintf("http://%s: 400 Bad Request: %s is out of order", node, node)
				if failed := slices.Contains(tc.sealed, node); strings.Contains(stderr, want) != failed {
					t.Errorf("reported %q: %v, want %v; stderr:\n%s", want, !failed, failed, stderr)
				}
			}
		})
	}
}

func TestUnsealOutputWhenEveryNodeUnseals(t *testing.T) {
	sealed, stdout, stderr, err := unsealCluster(t, nil)
	if err != nil || len(sealed) != 0 {
		t.Fatalf("safe unseal returned %v and left %v sealed\n%s", err, sealed, stderr)
	}
	// Strongbox reports the nodes in no particular order.
	lines := strings.Split(stdout, "\n")
	slices.Sort(lines)
	want := []string{"", "", "You need 1 key(s) to unseal the vaults.",
		"unsealing http://one.test...", "unsealing http://three.test...", "unsealing http://two.test..."}
	if !slices.Equal(lines, want) {
		t.Errorf("stdout was:\n%s", stdout)
	}
	if stderr != "" {
		t.Errorf("stderr was:\n%s", stderr)
	}
}
