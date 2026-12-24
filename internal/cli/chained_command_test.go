package cli

// Commands chained with -- run in one process, and Main moves from one to the
// next, so what one leaves behind for another shows only when the binary runs.

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// runIn invokes safe with args, home as its HOME, and env added to an
// environment that names no Vault.
func runIn(t *testing.T, home string, env []string, args ...string) (stdout, stderr string, status int) {
	t.Helper()
	cmd := exec.Command(safeBinary(t), args...)
	cmd.Env = append(os.Environ(),
		"HOME="+home, "SAFE_TARGET=", "VAULT_ADDR=", "VAULT_TOKEN=",
		"VAULT_NAMESPACE=", "VAULT_CACERT=")
	cmd.Env = append(cmd.Env, env...)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut

	var exitErr *exec.ExitError
	switch err := cmd.Run(); {
	case err == nil:
	case errors.As(err, &exitErr):
		status = exitErr.ExitCode()
	default:
		t.Fatalf("running safe %s: %v", strings.Join(args, " "), err)
	}
	return out.String(), errOut.String(), status
}

func TestExistsLetsTheNextCommandRun(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/a", map[string]string{"k": "v"})
	env := []string{"VAULT_ADDR=" + os.Getenv("VAULT_ADDR"), "VAULT_TOKEN=t"}

	_, stderr, status := runIn(t, t.TempDir(), env, "exists", "secret/a", "--", "set", "secret/b", "x=y")
	if status != 0 {
		t.Fatalf("exited %d:\n%s", status, stderr)
	}
	if kv := fv.get("secret/b"); kv["x"] != "y" {
		t.Errorf("secret/b = %v, want the chained set to have run", kv)
	}

	//A miss still stops the chain, silently.
	stdout, stderr, status := runIn(t, t.TempDir(), env, "exists", "secret/nope", "--", "set", "secret/c", "x=y")
	if status != 1 || stdout+stderr != "" {
		t.Errorf("exists on a missing secret: status %d, output %q", status, stdout+stderr)
	}
	if kv := fv.get("secret/c"); kv != nil {
		t.Errorf("secret/c = %v, want the chain stopped", kv)
	}
}
