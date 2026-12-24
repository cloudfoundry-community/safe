//go:build unix

package cli

// A target with ca_certs has them written to a temp file for the length of a
// command. A signal that ends the command must not leave the file behind.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSignalsRemoveTheTempCACertFile(t *testing.T) {
	const saferc = `version: 1
current: alpha
vaults:
  alpha:
    url: https://alpha.example.com
    token: token-alpha
    ca_certs:
      - "not a real certificate"
`
	for name, sig := range map[string]syscall.Signal{
		"SIGINT":  syscall.SIGINT,
		"SIGTERM": syscall.SIGTERM,
	} {
		t.Run(name, func(t *testing.T) {
			home, tmp := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(home, ".saferc"), []byte(saferc), 0600); err != nil {
				t.Fatalf("write .saferc: %v", err)
			}

			cmd := exec.Command(safeBinary(t), "auth", "token")
			cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+tmp,
				"SAFE_TARGET=", "VAULT_ADDR=", "VAULT_TOKEN=", "VAULT_CACERT=")
			// stdin stays open so the prompt blocks instead of hitting EOF.
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			defer func() { _ = stdin.Close() }()
			var output lockedBuffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatalf("starting safe auth: %v", err)
			}
			killer := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
			defer killer.Stop()

			certs := func() []string {
				found, err := filepath.Glob(filepath.Join(tmp, "safe-ca-cert*"))
				if err != nil {
					t.Fatalf("glob: %v", err)
				}
				return found
			}
			deadline := time.Now().Add(20 * time.Second)
			for !strings.Contains(output.String(), "Authenticating against") {
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatalf("safe never reached the prompt:\n%s", output.String())
				}
				time.Sleep(20 * time.Millisecond)
			}
			if len(certs()) != 1 {
				t.Errorf("found temp CA cert files %v before the signal, want one", certs())
			}

			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatalf("delivering %s: %v", name, err)
			}
			_ = cmd.Wait()
			if code := cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("safe exited %d on %s, want 1", code, name)
			}
			if left := certs(); len(left) != 0 {
				t.Errorf("%s left %v behind", name, left)
			}
		})
	}
}
