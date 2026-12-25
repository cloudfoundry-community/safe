package cli

// A mistyped x509 subcommand is usually followed by the options of the one that
// was meant. `safe x509' has none of those, so the first of them is rejected
// before the mistyped word is looked at, and it was the option that got the
// blame.

import (
	"strings"
	"testing"
)

func TestX509NamesTheUnknownSubcommandAndNotItsOptions(t *testing.T) {
	for _, args := range [][]string{
		{"x509", "isue", "--name", "x", "secret/y"},
		{"x509", "isue", "-n", "x", "secret/y"},
		{"x509", "isue", "secret/y", "--name=x"},
		{"-k", "x509", "isue", "--name", "x", "secret/y"},
		{"envvars", "--", "x509", "isue", "--name", "x"},
	} {
		stdout, stderr, status := run(t, args...)
		line := "safe " + strings.Join(args, " ")
		if status != 1 {
			t.Errorf("%s exited %d, want 1", line, status)
		}
		if !strings.Contains(stderr, "unrecognized x509 command 'isue'") {
			t.Errorf("%s: stderr = %q, want it to name isue", line, stderr)
		}
		if strings.Contains(stdout, "Here are the supported commands") {
			t.Errorf("%s printed the x509 help on standard output", line)
		}
	}
}

// Where the subcommand is right, or there is none, the option is the mistake.
func TestX509StillNamesAnOptionItDoesNotHave(t *testing.T) {
	for _, args := range [][]string{
		{"x509", "issue", "--bogus", "secret/y"},
		{"x509", "--bogus"},
		{"x509", "--bogus", "issue"},
	} {
		stdout, stderr, status := run(t, args...)
		line := "safe " + strings.Join(args, " ")
		if status != 1 || stdout != "" {
			t.Errorf("%s: status %d, stdout %q, want 1 and nothing", line, status, stdout)
		}
		if !strings.Contains(stderr, "bogus") || strings.Contains(stderr, "unrecognized x509 command") {
			t.Errorf("%s: stderr = %q, want it to name the option", line, stderr)
		}
	}
}

func TestX509HelpIsStillHelp(t *testing.T) {
	for _, args := range [][]string{
		{"x509"},
		{"x509", "-h"},
		{"x509", "--help"},
		{"help", "x509"},
		{"x509", "issue", "--help"},
		{"x509", "isue", "--help"},
	} {
		stdout, stderr, status := run(t, args...)
		if status != 0 || stderr != "" || stdout == "" {
			t.Errorf("safe %s: status %d, stderr %q, %d bytes of help",
				strings.Join(args, " "), status, stderr, len(stdout))
		}
	}
}
