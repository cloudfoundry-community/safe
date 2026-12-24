package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// The destination walk for --no-clobber cannot tell an unreadable subtree from
// an empty one, so it must not go ahead and overwrite it.
func TestMoveCopyTreeNoClobberRefusesADestinationItCannotInspect(t *testing.T) {
	for verb, move := range map[string]bool{"move": true, "copy": false} {
		t.Run(verb, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.set("secret/src/sub/a", map[string]string{"k": "new"})
			fv.set("secret/dst/sub/a", map[string]string{"k": "old"})
			fv.forbid("secret/dst/sub")

			err := v.MoveCopyTree("secret/src", "secret/dst", move, vault.MoveCopyOpts{SkipIfExists: true, Quiet: true})
			if err == nil {
				t.Error("expected an error, got nil")
			} else if vault.IsNotFound(err) {
				t.Errorf("the error reads as not-found, which --force hides: %v", err)
			}
			if got := mustGetSecret(t, fv, "secret/dst/sub/a")["k"]; got != "old" {
				t.Errorf("destination k = %q, want it untouched as %q", got, "old")
			}
			mustGetSecret(t, fv, "secret/src/sub/a")
		})
	}
}

// Being able to list a folder does not mean being able to see whether a secret
// shares its name.
func TestMoveCopyTreeNoClobberRefusesARootItCannotInspect(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"k": "new"})
	fv.setV2("kv2/src/a", map[string]string{"k": "new"})
	fv.setV2("kv2/dst", map[string]string{"k": "old"})
	fv.setV2("kv2/dst/other", map[string]string{"k": "old"})
	fv.forbidMetadata("kv2/dst")

	err := v.MoveCopyTree("kv2/src", "kv2/dst", false, vault.MoveCopyOpts{SkipIfExists: true, Quiet: true})
	if err == nil {
		t.Error("expected an error, got nil")
	}
	if got := fv.v2States("kv2/dst"); len(got) != 1 {
		t.Errorf("destination versions = %v, want the one it had", got)
	}
}
