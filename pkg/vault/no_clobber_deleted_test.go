package vault_test

import (
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A deleted secret can still be undeleted. A shallow copy adds a version on top
// and leaves it that way, so --no-clobber lets it through. A deep copy wipes
// the history first, which is the clobbering the option is there to prevent.
func TestNoClobberProtectsADeletedSecretFromADeepCopyOnly(t *testing.T) {
	deep := vault.MoveCopyOpts{Quiet: true, SkipIfExists: true, Deep: true, DeletedVersions: true}
	shallow := vault.MoveCopyOpts{Quiet: true, SkipIfExists: true}

	for name, op := range map[string]func(*vault.Vault, vault.MoveCopyOpts) error{
		"copy": func(v *vault.Vault, o vault.MoveCopyOpts) error { return v.Copy("kv2/src/a", "kv2/dst/a", o) },
		"move": func(v *vault.Vault, o vault.MoveCopyOpts) error { return v.Move("kv2/src/a", "kv2/dst/a", o) },
		"tree copy": func(v *vault.Vault, o vault.MoveCopyOpts) error {
			return v.MoveCopyTree("kv2/src", "kv2/dst", false, o)
		},
		"tree move": func(v *vault.Vault, o vault.MoveCopyOpts) error { return v.MoveCopyTree("kv2/src", "kv2/dst", true, o) },
	} {
		for kind, tc := range map[string]struct {
			opts vault.MoveCopyOpts
			want []string
		}{
			"deep":    {deep, []string{"alive", "deleted"}},
			"shallow": {shallow, []string{"alive", "deleted", "alive"}},
		} {
			t.Run(kind+" "+name, func(t *testing.T) {
				v, fv := newTestVault(t)
				fv.mountV2("kv2")
				fv.setV2("kv2/src/a", map[string]string{"k": "new"})
				fv.setV2("kv2/dst/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
				fv.deleteV2("kv2/dst/a", 2)

				if err := op(v, tc.opts); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := fv.v2States("kv2/dst/a"); !slices.Equal(got, tc.want) {
					t.Errorf("destination versions = %v, want %v", got, tc.want)
				}
				if kind == "deep" {
					if got := fv.v2States("kv2/src/a"); !slices.Equal(got, []string{"alive"}) {
						t.Errorf("source versions = %v, want [alive]", got)
					}
				}
			})
		}
	}
}

// Not being allowed to look is not the same as finding nothing there.
func TestNoClobberDeepCopyRefusesADestinationItCannotInspect(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"k": "new"})
	fv.setV2("kv2/dst", map[string]string{"k": "1"})
	fv.deleteV2("kv2/dst", 1)
	fv.forbidMetadata("kv2/dst")

	if err := v.Copy("kv2/src", "kv2/dst", vault.MoveCopyOpts{Quiet: true, SkipIfExists: true, Deep: true}); err == nil {
		t.Error("expected an error, got nil")
	}
	if got := fv.v2States("kv2/dst"); !slices.Equal(got, []string{"deleted"}) {
		t.Errorf("destination versions = %v, want [deleted]", got)
	}
}
