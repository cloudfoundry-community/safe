package vault_test

import (
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A move that declines to overwrite its destination has copied nothing, so
// the source is the only place its value exists and must be left alone.
func TestMoveNoClobberKeepsTheSourceItDeclinedToCopy(t *testing.T) {
	t.Run("kv v1", func(t *testing.T) {
		v, fv := newTestVault(t)
		fv.set("secret/src", map[string]string{"k": "new"})
		fv.set("secret/dst", map[string]string{"k": "old"})

		if err := v.Move("secret/src", "secret/dst", vault.MoveCopyOpts{SkipIfExists: true, Quiet: true}); err != nil {
			t.Fatalf("Move: %v", err)
		}
		if got := mustGetSecret(t, fv, "secret/src")["k"]; got != "new" {
			t.Errorf("source k = %q, want it untouched as %q", got, "new")
		}
		if got := mustGetSecret(t, fv, "secret/dst")["k"]; got != "old" {
			t.Errorf("destination k = %q, want it untouched as %q", got, "old")
		}
	})

	for name, opts := range map[string]vault.MoveCopyOpts{
		"kv v2":      {SkipIfExists: true, Quiet: true},
		"kv v2 deep": {SkipIfExists: true, Quiet: true, Deep: true, DeletedVersions: true},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/src", map[string]string{"k": "new"})
			fv.setV2("kv2/dst", map[string]string{"k": "old"})

			if err := v.Move("kv2/src", "kv2/dst", opts); err != nil {
				t.Fatalf("Move: %v", err)
			}
			for _, path := range []string{"kv2/src", "kv2/dst"} {
				if got := fv.v2States(path); !slices.Equal(got, []string{"alive"}) {
					t.Errorf("%s versions = %v, want [alive]", path, got)
				}
			}
		})
	}
}

// With nothing at the destination the same option changes nothing: the move
// goes ahead and the source is removed.
func TestMoveNoClobberStillMovesToAFreePath(t *testing.T) {
	v, fv := newTestVault(t)
	fv.set("secret/src", map[string]string{"k": "new"})

	if err := v.Move("secret/src", "secret/dst", vault.MoveCopyOpts{SkipIfExists: true, Quiet: true}); err != nil {
		t.Fatalf("Move: %v", err)
	}
	secretAbsent(t, fv, "secret/src")
	if got := mustGetSecret(t, fv, "secret/dst")["k"]; got != "new" {
		t.Errorf("destination k = %q, want %q", got, "new")
	}
}
