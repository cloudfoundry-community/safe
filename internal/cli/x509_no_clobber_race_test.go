package cli

// With --no-clobber the destination is looked at before a key is generated.
// Whatever turns up there during the seconds that takes is no less somebody
// else's than what was there before.

import (
	"slices"
	"strings"
	"testing"
)

func TestNoClobberSparesASecretCreatedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signedBy string
		read     int
	}{
		{"self-signed", "", 1},
		{"self-signed, at the last moment", "", 2},
		{"signed by a CA", "secret/ca", 1},
		{"signed by a CA, at the last moment", "secret/ca", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			storeCertV2(t, fv, "secret/ca", newECCA(t, "ca"))
			fv.afterRequest(`^GET /v1/secret/data/b(\?.*)?$`, tc.read, func() {
				fv.setV2("secret/b", map[string]string{"theirs": "yes"})
			})

			c := batchIssueCLI(t)
			c.opt.X509.Issue.SignedBy = tc.signedBy
			c.opt.SkipIfExists = true
			var err error
			stderr := captureStderr(t, func() { err = c.cmdX509Issue("x509 issue", "secret/a", "secret/b", "secret/c") })
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			if got := latestV2(t, fv, "secret/b"); len(got) != 1 || got["theirs"] != "yes" {
				t.Errorf("the other secret was overwritten; it now has %d attributes", len(got))
			}
			for _, path := range []string{"secret/a", "secret/c"} {
				if latestV2(t, fv, path)["certificate"] == "" {
					t.Errorf("no certificate was written to %s", path)
				}
			}
			if n := strings.Count(stderr, "Cowardly refusing to create a new certificate in"); n != 1 || !strings.Contains(stderr, "secret/b") {
				t.Errorf("stderr does not say, once, that secret/b was left alone:\n%s", stderr)
			}
		})
	}
}

// A path left alone is not among those written, and --quiet keeps the notice
// back as it does for one found at the start.
func TestNoClobberReportsWhatItWroteAndWhatItDidNot(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	storeCert(t, fv, "secret/ca", newECCA(t, "ca"))
	fv.afterRequest(`^GET /v1/secret/b(\?.*)?$`, 1, func() {
		fv.set("secret/b", map[string]string{"theirs": "yes"})
	})
	fv.denyPut("secret/c")

	c := batchIssueCLI(t)
	c.opt.SkipIfExists = true
	c.opt.Quiet = true
	var err error
	stderr := captureStderr(t, func() { err = c.cmdX509Issue("x509 issue", "secret/a", "secret/b", "secret/c") })
	if err == nil || !strings.Contains(err.Error(), "secret/c") || strings.Contains(err.Error(), "secret/b") {
		t.Errorf("error = %v, want only secret/c in it", err)
	}
	var wrote []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "wrote") {
			wrote = append(wrote, line)
		}
	}
	if len(wrote) != 1 || !slices.ContainsFunc(wrote, func(l string) bool { return strings.Contains(l, "secret/a") }) {
		t.Errorf("reported as written: %q, want only secret/a", wrote)
	}
	if strings.Contains(stderr, "Cowardly") {
		t.Errorf("--quiet let the notice through:\n%s", stderr)
	}
}
