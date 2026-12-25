package cli

// safe delete takes any number of paths. The first one that could not be
// deleted used to end the run, with the ones after it still there.

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDeleteTriesEveryPathAndReportsEveryFailure(t *testing.T) {
	for _, recurse := range []bool{false, true} {
		t.Run(map[bool]string{false: "one by one", true: "recursive"}[recurse], func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			for _, path := range []string{"secret/a", "secret/b", "secret/c", "secret/d"} {
				fv.set(path, map[string]string{"k": "v"})
			}
			//The answer names no path, as Vault's own does not.
			denyRequests(t, fv, `^DELETE /v1/secret/[ac]$`)

			c := newTestCLI(t)
			c.opt.Delete.Recurse = recurse
			c.opt.Delete.Force = true
			err := c.cmdDelete("delete", "secret/a", "secret/b", "secret/c", "secret/d")
			if err == nil {
				t.Fatal("two paths were not deleted, and nothing was said")
			}
			for _, path := range []string{"secret/a", "secret/c"} {
				if !strings.Contains(err.Error(), path) {
					t.Errorf("error = %q, want it to name %s", err, path)
				}
			}
			for _, path := range []string{"secret/b", "secret/d"} {
				if kv := fv.get(path); kv != nil {
					t.Errorf("%s = %v, want it deleted", path, kv)
				}
				if strings.Contains(err.Error(), path) {
					t.Errorf("error = %q, want nothing about %s, which was deleted", err, path)
				}
			}
		})
	}
}

// A missing path is a failure without --force and is passed over with it. In
// neither case does it stop the rest, or hide a failure of another kind.
func TestDeleteGoesOnPastAMissingPath(t *testing.T) {
	for _, force := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "forced"}[force], func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			fv.set("secret/refused", map[string]string{"k": "v"})
			fv.set("secret/there", map[string]string{"k": "v"})
			denyRequests(t, fv, `^DELETE /v1/secret/refused$`)

			c := newTestCLI(t)
			c.opt.Delete.Force = force
			err := c.cmdDelete("delete", "secret/missing", "secret/refused", "secret/there")
			if err == nil || !strings.Contains(err.Error(), "secret/refused") {
				t.Errorf("error = %v, want it to name secret/refused", err)
			}
			if err != nil && strings.Contains(err.Error(), "secret/missing") == force {
				t.Errorf("error = %q with force %v", err, force)
			}
			if kv := fv.get("secret/there"); kv != nil {
				t.Errorf("secret/there = %v, want it deleted", kv)
			}
		})
	}
}

// What could not be inspected under one path says nothing about the others.
func TestRecursiveDeleteSpeaksOnlyForItsOwnPath(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/one/a", map[string]string{"k": "v"})
	fv.set("secret/one/hidden/b", map[string]string{"k": "v"})
	fv.set("secret/two/a", map[string]string{"k": "v"})
	fv.set("secret/three/a", map[string]string{"k": "v"})
	denyRequests(t, fv, `^(GET /v1/secret/one/hidden|DELETE /v1/secret/two/a)`)

	c := newTestCLI(t)
	c.opt.Delete.Recurse = true
	c.opt.Delete.Force = true
	err := c.cmdDelete("delete", "secret/one", "secret/two", "secret/three")
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if strings.Contains(err.Error(), "everything else was deleted") {
		t.Errorf("error = %q, which claims secret/two was deleted", err)
	}
	for _, want := range []string{"secret/one", "secret/two"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to name %s", err, want)
		}
	}
	for _, path := range []string{"secret/one/a", "secret/three/a"} {
		if kv := fv.get(path); kv != nil {
			t.Errorf("%s = %v, want it deleted", path, kv)
		}
	}
}

// Each tree is asked about before any goes. A run cut short at a later question
// would otherwise end without a word about a failure that came before it.
func TestRecursiveDeleteAsksAboutEveryPathFirst(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	for _, path := range []string{"secret/a/x", "secret/b/x", "secret/c/x"} {
		fv.set(path, map[string]string{"k": "v"})
	}
	withStdin(t, "y\nn\ny\n")

	c := newTestCLI(t)
	c.opt.Delete.Recurse = true
	var err error
	stderr := captureStderr(t, func() { err = c.cmdDelete("delete", "secret/a", "secret/b", "secret/c") })
	if err != nil {
		t.Fatalf("cmdDelete: %v", err)
	}
	if n := strings.Count(stderr, "Recursively"); n != 3 {
		t.Errorf("asked %d times, want 3:\n%s", n, stderr)
	}
	for path, gone := range map[string]bool{"secret/a/x": true, "secret/b/x": false, "secret/c/x": true} {
		if (fv.get(path) == nil) != gone {
			t.Errorf("%s = %v, want it gone: %v", path, fv.get(path), gone)
		}
	}
}

// The end of the answers ends the run, which takes a process to see.
func TestRecursiveDeleteRemovesNothingWhenTheAnswersRunOut(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/a/x", map[string]string{"k": "v"})
	fv.set("secret/b/x", map[string]string{"k": "v"})

	cmd := exec.Command(safeBinary(t), "delete", "-r", "secret/a", "secret/b")
	cmd.Stdin = strings.NewReader("y\n")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Errorf("safe delete exited 0:\n%s", out)
	}
	if kv := fv.get("secret/a/x"); kv == nil {
		t.Error("secret/a was deleted before the question about secret/b was answered")
	}
}

// The error for a single path is what it always was, so that whatever reads it
// goes on finding what it looks for.
func TestDeleteOfOnePathReportsItsErrorAsItIs(t *testing.T) {
	isolateHome(t)
	newCLIFake(t)
	err := newTestCLI(t).cmdDelete("delete", "secret/missing")
	if err == nil || err.Error() != "no secret exists at path `secret/missing`" {
		t.Errorf("error = %v", err)
	}
}
