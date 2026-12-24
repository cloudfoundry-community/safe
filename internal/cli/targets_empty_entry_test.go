package cli

// captureStderr mutates os.Stderr — do NOT add t.Parallel to any test in
// this file.

import (
	"strings"
	"testing"
)

func TestCmdTargets_ListsPastATargetWithNoBody(t *testing.T) {
	for _, asJSON := range []bool{false, true} {
		isolateHome(t)
		writeSaferc(t, "version: 1\ncurrent: alpha\nvaults:\n  alpha:\n    url: http://127.0.0.1:1\n    token: t\n  empty:\n")
		c := newTestCLI(t)
		c.opt.Targets.JSON = asJSON

		var err error
		var stderr string
		stdout := captureStdout(t, func() {
			stderr = captureStderr(t, func() {
				err = c.cmdTargets("targets")
			})
		})
		if err != nil {
			t.Fatalf("json=%v: cmdTargets: %v", asJSON, err)
		}
		if !strings.Contains(stdout+stderr, "alpha") {
			t.Errorf("json=%v: alpha is not listed:\n%s%s", asJSON, stdout, stderr)
		}
	}
}
