package cli

// A command line safe cannot parse has no command as far as the option parser
// is concerned, and no command at all is a request for help. So a mistyped
// flag printed the command listing and exited 0, and safe export --al wrote
// that listing into the backup file.

import (
	"strings"
	"testing"
)

func TestAnOptionSafeCannotParseIsReportedAndFails(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"delete", "--recursive", "-f", "secret/a"}, "recursive"},
		{[]string{"export", "--al", "secret"}, "al"},
		{[]string{"get", "-Z", "secret/a"}, "Z"},
		{[]string{"gen", "-l", "abc", "secret/a:k"}, "abc"},
		{[]string{"gen", "-l"}, "missing required value"},
	} {
		stdout, stderr, status := run(t, tc.args...)
		line := "safe " + strings.Join(tc.args, " ")
		if status != 1 {
			t.Errorf("%s exited %d, want 1", line, status)
		}
		if stdout != "" {
			t.Errorf("%s wrote to standard output:\n%s", line, stdout)
		}
		if !strings.Contains(stderr, "!! ") || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: stderr = %q, want the error naming %q", line, stderr, tc.want)
		}
	}
}

// Asking for help is still not a mistake.
func TestAskingForHelpStillSucceeds(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "Valid commands are:"},
		{[]string{"help"}, "Valid commands are:"},
		{[]string{"get", "--help"}, "USAGE: safe get"},
	} {
		stdout, stderr, status := run(t, tc.args...)
		if status != 0 || stderr != "" || !strings.Contains(stdout, tc.want) {
			t.Errorf("safe %s: status %d, stderr %q, stdout:\n%s",
				strings.Join(tc.args, " "), status, stderr, stdout)
		}
	}
}
