package cli

// A finished rekey has already retired the old unseal keys, so the new ones
// have to reach the operator whatever happens to the copy safe saves.
//
// captureStdout mutates os.Stdout — do NOT add t.Parallel to any test in
// this file.

import (
	"strings"
	"testing"
)

func TestCmdRekey_ShowsNewKeysWhenSavingThemFails(t *testing.T) {
	isolateHome(t)
	f := newRekeyFake(t, []string{"new-key-one", "new-key-two"})
	f.mu.Lock()
	f.failKV = true
	f.mu.Unlock()
	c := rekeyCLI(t)
	c.opt.Rekey.NKeys = 2
	c.opt.Rekey.Threshold = 2
	c.opt.Rekey.Persist = true

	var err error
	out := captureStdout(t, func() {
		err = c.cmdRekey("rekey")
	})
	if err == nil || !strings.Contains(err.Error(), "failed to save seal keys") {
		t.Errorf("got error %v, want the seal-key save failure", err)
	}
	for _, key := range []string{"new-key-one", "new-key-two"} {
		if !strings.Contains(out, key) {
			t.Errorf("%s was never shown; stdout:\n%s", key, out)
		}
	}
}
