package cli

import (
	"testing"
)

// A revert replaces the version it saw. When another writer gets in between
// its look at the secret and its write, the write is refused and made again
// against what is there now, rather than landing unseen on top of it.
func TestRevertChecksTheVersionItReplaces(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.afterRequest(`^GET /v1/secret/data/a(\?version=0)?$`, 1, func() {
		fv.setV2("secret/a", map[string]string{"k": "theirs"})
	})

	if err := newTestCLI(t).cmdRevert("revert", "secret/a", "1"); err != nil {
		t.Fatalf("cmdRevert: %v", err)
	}
	if n := len(fv.putDataBodies("secret/a")); n != 2 {
		t.Errorf("revert wrote %d time(s), want a refused write and its retry", n)
	}
	if n := len(fv.versionStates("secret/a")); n != 4 {
		t.Fatalf("secret/a has %d versions, want 4", n)
	}
	assertRawJSON(t, "version 3", fv.versionRaw("secret/a", 3), map[string]string{"k": `"theirs"`})
	assertRawJSON(t, "version 4", fv.versionRaw("secret/a", 4), map[string]string{"k": `"1"`})
}

// A deleted latest version has nothing to read, and revert is how it is
// replaced with one that does. Values keep their JSON types on the way.
func TestRevertOverADeletedLatestVersion(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2Raw(t, "secret/a", `{"port":8443,"k":"1"}`, `{"k":"2"}`)
	fv.deleteV2("secret/a", 2)

	if err := newTestCLI(t).cmdRevert("revert", "secret/a", "1"); err != nil {
		t.Fatalf("cmdRevert: %v", err)
	}
	if got := fv.versionStates("secret/a"); !equalStrings(got, []string{"alive", "deleted", "alive"}) {
		t.Fatalf("versions = %v, want [alive deleted alive]", got)
	}
	assertRawJSON(t, "version 3", fv.versionRaw("secret/a", 3), map[string]string{"port": "8443", "k": `"1"`})
}
