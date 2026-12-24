package vault_test

import (
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A subtree the token cannot list may still hold secrets. The rest is deleted,
// but the caller must not be told that everything is gone.
func TestDeleteTreeReportsWhatItCouldNotInspect(t *testing.T) {
	v, fv := newTestVault(t)
	fv.set("secret/t/a", map[string]string{"k": "1"})
	fv.set("secret/t/one/b", map[string]string{"k": "2"})
	fv.set("secret/t/two/c", map[string]string{"k": "3"})
	fv.forbid("secret/t/one")
	fv.forbid("secret/t/two")

	err := v.DeleteTree("secret/t", vault.DeleteOpts{})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "2 ") || !strings.Contains(err.Error(), "secret/t") {
		t.Errorf("the error does not say that 2 paths under secret/t were skipped: %v", err)
	}
	if vault.IsNotFound(err) {
		t.Errorf("the error reads as not-found, which --force hides: %v", err)
	}
	secretAbsent(t, fv, "secret/t/a")
	mustGetSecret(t, fv, "secret/t/one/b")
	mustGetSecret(t, fv, "secret/t/two/c")
}

// The same has to hold when a delete fails too, with neither problem hiding the
// other.
func TestDeleteTreeReportsSkipsAlongsideAFailedDelete(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/t/a", map[string]string{"k": "1"})
	fv.setV2("kv2/t/sub/b", map[string]string{"k": "2"})
	fv.forbid("kv2/t/sub")
	fv.refuseVersionDeletes("kv2/t/a")

	err := v.DeleteTree("kv2/t", vault.DeleteOpts{All: true})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	for _, want := range []string{"1 ", "403"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not mention %q: %v", want, err)
		}
	}
}
