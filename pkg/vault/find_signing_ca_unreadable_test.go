package vault_test

import (
	"strings"
	"testing"
)

// A sibling authority that is there and cannot be read is not a missing one.
// Being told it does not exist sends the reader looking for the wrong problem.
func TestFindSigningCAReportsASiblingItCannotRead(t *testing.T) {
	t.Parallel()
	v, fv := newTestVault(t)
	ca := caNamed(t, "sibling")
	leaf := leafSignedBy(t, ca)
	writeCert(t, v, "secret/x/ca", ca)
	fv.forbid("secret/x/ca")

	_, _, err := v.FindSigningCA(leaf, "secret/x/cert", "")
	if err == nil {
		t.Fatal("FindSigningCA found an authority it was not allowed to read")
	}
	for _, want := range []string{"secret/x/ca", "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "no 'ca' sibling found") {
		t.Errorf("error %q says the sibling does not exist", err)
	}
}
