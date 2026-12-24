package cli

import (
	"strings"
	"testing"
)

// Version numbers start at 1. Reverting to 0 did nothing and said it worked,
// even for a secret that is not there.
func TestRevertRefusesVersionZero(t *testing.T) {
	isolateHome(t)
	newCLIFake(t).set("secret/a", map[string]string{"k": "v"})

	for _, path := range []string{"secret/a", "secret/nope"} {
		err := newTestCLI(t).cmdRevert("revert", path, "0")
		if err == nil || !strings.Contains(err.Error(), "positive integer") {
			t.Errorf("revert %s 0 = %v, want the positive integer error", path, err)
		}
	}
}
