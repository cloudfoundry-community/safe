package cli

import (
	"strings"
	"testing"
)

// get --keys of several paths lists a missing one with no keys, and warns.
// One it was refused got the same treatment, so a script could not tell a
// secret it may not read from one that is not there.
func TestGetKeysOfSeveralPathsFailsOnARefusedRead(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/a", map[string]string{"k": "v"})
	fv.set("secret/no", map[string]string{"k": "v"})
	fv.denyGet("secret/no")

	c := newTestCLI(t)
	c.opt.Get.KeysOnly = true
	var err error
	out := captureStdout(t, func() { err = c.cmdGet("get", "secret/a", "secret/no", "secret/missing") })
	if err == nil {
		t.Fatalf("get --keys reported success and printed:\n%s", out)
	}
	if !strings.Contains(err.Error(), "permission denied: secret/no") {
		t.Errorf("error = %q, want the refusal of secret/no", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want nothing beside the error", out)
	}
}

func TestGetKeysOfSeveralPathsStillWarnsAboutAMissingOne(t *testing.T) {
	isolateHome(t)
	newCLIFake(t).set("secret/a", map[string]string{"k": "v"})

	c := newTestCLI(t)
	c.opt.Get.KeysOnly = true
	var err error
	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() {
			err = c.cmdGet("get", "secret/a", "secret/a:nope", "secret/missing")
		})
	})
	if err != nil {
		t.Fatalf("cmdGet: %v", err)
	}
	if want := "---\nsecret/a:\n- k\n\nsecret/missing: []\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, "secret/missing") {
		t.Errorf("stderr = %q, want a warning naming secret/missing", stderr)
	}
}

// The one-path form errors on a miss, and its help says so. What it prints for
// a versioned path is read by other programs.
func TestGetKeysOfOnePath(t *testing.T) {
	isolateHome(t)
	newCLIFakeV2(t).setV2("secret/a", map[string]string{"x": "1", "y": "2"}, map[string]string{"z": "3"})

	c := newTestCLI(t)
	c.opt.Get.KeysOnly = true
	out := captureStdout(t, func() {
		if err := c.cmdGet("get", "secret/a^1"); err != nil {
			t.Fatalf("cmdGet: %v", err)
		}
	})
	if out != "x\ny\n" {
		t.Errorf("get --keys secret/a^1 = %q, want %q", out, "x\ny\n")
	}
	for _, path := range []string{"secret/missing", "secret/a:nope"} {
		if err := c.cmdGet("get", path); err == nil {
			t.Errorf("get --keys %s succeeded, want an error", path)
		}
	}
	if help := helpText(t, "get"); strings.Contains(help, "will not error") {
		t.Errorf("safe help get says a missing path is not an error:\n%s", help)
	}
}

// helpText renders one registered help topic, unwrapped onto a single line so
// that a phrase can be looked for wherever the lines break.
func helpText(t *testing.T, topic string) string {
	t.Helper()
	var out strings.Builder
	if err := newRegisteredRunner(&Options{}).Help(&out, topic); err != nil {
		t.Fatalf("help %s: %v", topic, err)
	}
	return strings.Join(strings.Fields(out.String()), " ")
}
