package cli

import (
	"strings"
	"testing"
)

// revert -d undeletes the version it reverts to for as long as it takes to
// read it. When a later step failed it stayed that way, and a value somebody
// had deleted could be read again.
func TestRevertDeletesTheVersionAgainWhenItFails(t *testing.T) {
	for _, tc := range []struct{ name, deny string }{
		{"read refused", `^GET /v1/secret/data/a`},
		{"write refused", `^(PUT|POST) /v1/secret/data/a`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
			fv.deleteV2("secret/a", 1)
			denyRequests(t, fv, tc.deny)

			c := newTestCLI(t)
			c.opt.Revert.Deleted = true
			err := c.cmdRevert("revert", "secret/a", "1")
			if err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Errorf("error = %v, want the refusal", err)
			}
			if got := fv.versionStates("secret/a"); !equalStrings(got, []string{"deleted", "alive"}) {
				t.Errorf("versions = %v, want version 1 deleted again", got)
			}
		})
	}
}

// If even that fails, the error has to say so: a deleted value is readable.
func TestRevertReportsAVersionItCouldNotDeleteAgain(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.deleteV2("secret/a", 1)
	denyRequests(t, fv, `^(PUT|POST) /v1/secret/(data|delete)/a`)

	c := newTestCLI(t)
	c.opt.Revert.Deleted = true
	err := c.cmdRevert("revert", "secret/a", "1")
	if err == nil || !strings.Contains(err.Error(), "could not delete version 1") {
		t.Errorf("error = %v, want it to say version 1 was left undeleted", err)
	}
}

func TestRevertToADeletedVersionStillWorks(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.deleteV2("secret/a", 1)

	c := newTestCLI(t)
	c.opt.Revert.Deleted = true
	if err := c.cmdRevert("revert", "secret/a", "1"); err != nil {
		t.Fatalf("cmdRevert: %v", err)
	}
	if got := fv.versionStates("secret/a"); !equalStrings(got, []string{"deleted", "alive", "alive"}) {
		t.Errorf("versions = %v, want [deleted alive alive]", got)
	}
	assertRawJSON(t, "secret/a", fv.versionRaw("secret/a", 3), map[string]string{"k": `"1"`})
}
