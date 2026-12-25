//go:build unix

package cli

// A signal that ends `safe rekey` at the unseal key prompt must cancel the
// rekey on the server first; otherwise it stays in progress until somebody
// else cancels it.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestSignalsCancelARekeyInProgress(t *testing.T) {
	for name, sig := range map[string]syscall.Signal{
		"SIGINT":  syscall.SIGINT,
		"SIGTERM": syscall.SIGTERM,
		"SIGHUP":  syscall.SIGHUP,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeRekeyVault{
				required: 1,
				newKeys:  []string{"new-key-one"},
				kv:       &cliFakeVault{data: map[string]map[string]string{}},
			}
			var cancels atomic.Int32
			started := make(chan struct{}, 8)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fake.ServeHTTP(w, r)
				if r.URL.Path != "/v1/sys/rekey/init" {
					return
				}
				switch r.Method {
				case http.MethodDelete:
					cancels.Add(1)
				case http.MethodGet:
					if fake.openNonce() != "" {
						started <- struct{}{}
					}
				}
			}))
			t.Cleanup(srv.Close)

			cmd := exec.Command(safeBinary(t), "rekey")
			cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "SAFE_TARGET=",
				"VAULT_ADDR="+srv.URL, "VAULT_TOKEN=test-token")
			// stdin stays open so the prompt blocks instead of hitting EOF.
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			defer func() { _ = stdin.Close() }()
			var output lockedBuffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatalf("starting safe rekey: %v", err)
			}
			killer := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
			defer killer.Stop()

			select {
			case <-started:
			case <-time.After(20 * time.Second):
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("safe never started the rekey:\n%s", output.String())
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatalf("delivering %s: %v", name, err)
			}
			_ = cmd.Wait()

			if code := cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("safe exited %d on %s, want 1", code, name)
			}
			// Nothing was open at the start, so the only cancel is ours.
			if n := cancels.Load(); n != 1 {
				t.Errorf("the server saw %d rekey cancels, want 1", n)
			}
			if nonce := fake.openNonce(); nonce != "" {
				t.Errorf("rekey %s is still open on the server", nonce)
			}
			if !strings.Contains(output.String(), "rekey canceled successfully") {
				t.Errorf("expected the cancel reported, got:\n%s", output.String())
			}
		})
	}
}
