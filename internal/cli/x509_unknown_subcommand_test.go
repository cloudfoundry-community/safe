package cli

// Everything after `safe x509' that is not one of its subcommands arrives at
// the handler for x509 itself. It used to be ignored: the help was printed on
// standard output and the run exited 0, so a mistyped subcommand in a script
// read as one that had done its work.

import (
	"strings"
	"testing"
)

func TestX509NamesASubcommandItDoesNotHave(t *testing.T) {
	stdout, stderr, status := run(t, "x509", "isue", "secret/x")
	if status == 0 {
		t.Error("safe x509 isue exited 0")
	}
	if !strings.Contains(stderr, "unrecognized x509 command 'isue'") {
		t.Errorf("stderr = %q, want it to name the word", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing on it", stdout)
	}
}

func TestX509AloneStillPrintsItsHelp(t *testing.T) {
	stdout, stderr, status := run(t, "x509")
	if status != 0 {
		t.Errorf("safe x509 exited %d: %s", status, stderr)
	}
	if !strings.Contains(stdout, "Here are the supported commands") {
		t.Errorf("stdout = %q, want the x509 help", stdout)
	}
}
