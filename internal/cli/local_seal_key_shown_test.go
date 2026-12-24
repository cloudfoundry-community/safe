//go:build unix

package cli

// The seal key of new file or raft storage exists nowhere but in the answer
// to init. `safe local` has to show it once, right away, however the rest of
// its startup goes and however quiet it was asked to be.
//
// captureStderr mutates os.Stderr — do NOT add t.Parallel to any test in
// this file.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const localSealKeyLine = "Your Vault Seal Key is local-seal-key"

func TestCmdLocal_ShowsTheSealKeyOfNewStorageOnce(t *testing.T) {
	for _, storage := range []string{"file", "raft"} {
		for _, quiet := range []bool{false, true} {
			name := storage
			if quiet {
				name += " quiet"
			}
			t.Run(name, func(t *testing.T) {
				isolateHome(t)
				installFakeLocalVault(t)
				c := localCLI(t)
				c.opt.Quiet = quiet
				dir := filepath.Join(t.TempDir(), "data")
				if storage == "raft" {
					c.opt.Local.Raft = dir
					c.opt.Local.Port, c.opt.Local.ClusterPort = freeRaftPorts(t)
				} else {
					c.opt.Local.File = dir
					c.opt.Local.Port = freePort(t)
				}

				var err error
				var stderr string
				stdout := captureStdout(t, func() {
					stderr = captureStderr(t, func() {
						err = c.cmdLocal("local")
					})
				})
				if err != nil {
					t.Fatalf("cmdLocal: %v\nstderr:\n%s", err, stderr)
				}
				if n := strings.Count(stderr, localSealKeyLine); n != 1 {
					t.Errorf("the seal key was shown %d times, want once; stderr:\n%s", n, stderr)
				}
				if strings.Contains(stdout, "local-seal-key") {
					t.Errorf("the seal key went to stdout:\n%s", stdout)
				}
			})
		}
	}
}

func TestCmdLocal_NeverShowsTheSealKeyOfAMemoryServer(t *testing.T) {
	isolateHome(t)
	installFakeLocalVault(t)
	c := localCLI(t)
	c.opt.Local.Memory = true
	c.opt.Local.Port = freePort(t)

	var err error
	var stderr string
	stdout := captureStdout(t, func() {
		stderr = captureStderr(t, func() {
			err = c.cmdLocal("local")
		})
	})
	if err != nil {
		t.Fatalf("cmdLocal: %v\nstderr:\n%s", err, stderr)
	}
	if strings.Contains(stdout+stderr, "Seal Key") || strings.Contains(stdout+stderr, "local-seal-key") {
		t.Errorf("a memory-backed server showed its seal key:\n%s%s", stdout, stderr)
	}
}

// A failure after init ends safe, but the storage it initialized stays, and
// opening it again takes the key.
func TestLocalShowsTheSealKeyWhenStartupFailsAfterInit(t *testing.T) {
	installFakeLocalVault(t)
	t.Setenv("SAFE_FAKE_VAULT_FAIL", "mounts-list")
	home := t.TempDir()
	p := startSafeLocalWith(t, home, "late-failure", "",
		"local", "--engine", "vault", "--as", "late-failure", "--file", filepath.Join(home, "db"))
	err, ok := p.waitExit(40 * time.Second)
	if !ok {
		t.Fatalf("safe local did not exit:\n%s", p.output.String())
	}
	if err == nil {
		t.Errorf("safe local succeeded although listing the mounts failed")
	}
	if n := strings.Count(p.output.String(), localSealKeyLine); n != 1 {
		t.Errorf("the seal key was shown %d times, want once:\n%s", n, p.output.String())
	}
}
