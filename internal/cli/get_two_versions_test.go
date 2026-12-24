package cli

import (
	"strings"
	"testing"
)

// The output of get is keyed by path, so two versions of one secret landed on
// top of each other and printed as a mix of both that was never stored.
func TestGetRefusesOnePathAtTwoVersions(t *testing.T) {
	for _, args := range [][]string{
		{"secret/a^1", "secret/a^2"},
		{"secret/a", "secret/a^1"},
		{"secret/a:a^1", "secret/b", "secret/a:b^2"},
	} {
		for _, keys := range []bool{false, true} {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/a", map[string]string{"a": "1", "b": "2"}, map[string]string{"a": "3", "b": "4"})
			fv.setV2("secret/b", map[string]string{"k": "v"})

			c := newTestCLI(t)
			c.opt.Get.KeysOnly = keys
			var err error
			out := captureStdout(t, func() { err = c.cmdGet("get", args...) })
			if err == nil {
				t.Errorf("get %v (keys: %v) printed %q, want a refusal", args, keys, out)
				continue
			}
			if out != "" || !strings.Contains(err.Error(), "secret/a") || !strings.Contains(err.Error(), "version") {
				t.Errorf("get %v: stdout %q, error %q", args, out, err)
			}
		}
	}
}

// Several keys of one version, and different secrets at different versions,
// have nothing to mix up.
func TestGetStillMergesKeysOfOneVersion(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/a", map[string]string{"a": "1", "b": "2"}, map[string]string{"a": "3"})
	fv.setV2("secret/b", map[string]string{"k": "v"}, map[string]string{"k": "w"})

	out := captureStdout(t, func() {
		if err := newTestCLI(t).cmdGet("get", "secret/a:a^1", "secret/a:b^1", "secret/b^2"); err != nil {
			t.Fatalf("cmdGet: %v", err)
		}
	})
	want := "---\nsecret/a:\n  a: \"1\"\n  b: \"2\"\nsecret/b:\n  k: w\n\n"
	if out != want {
		t.Errorf("get = %q, want %q", out, want)
	}
}
