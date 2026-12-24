package cli

// `safe auth token` replaces the saved token with what it reads, so reading
// nothing must leave the saved one alone.
//
// captureStderr mutates os.Stderr — do NOT add t.Parallel to any test in
// this file.

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
)

func TestCmdAuth_TokenRefusesToSaveNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		input string
		eof   bool
	}{
		"empty line":  {input: "\n"},
		"only spaces": {input: "  \n"},
		"no input":    {input: "", eof: true},
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			writeSaferc(t, "version: 1\ncurrent: alpha\nvaults:\n  alpha:\n    url: http://127.0.0.1:1\n    token: saved\n")
			prompt.SetReader(strings.NewReader(tc.input))
			t.Cleanup(func() { prompt.SetReader(nil) })

			var err error
			captureStderr(t, func() {
				err = newTestCLI(t).cmdAuth("auth", "token")
			})
			if err == nil {
				t.Error("cmdAuth accepted an empty token")
			}
			if tc.eof && !errors.Is(err, io.EOF) {
				t.Errorf("got error %v, want it to wrap io.EOF", err)
			}
			if got := readConfig(t).Vaults["alpha"].Token; got != "saved" {
				t.Errorf("the saved token is now %q, want it untouched", got)
			}
		})
	}
}
