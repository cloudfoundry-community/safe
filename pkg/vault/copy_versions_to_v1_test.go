package vault_test

import (
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

var deepCopy = vault.MoveCopyOpts{Quiet: true, Deep: true, DeletedVersions: true}

// versionedSources seeds kv2 secrets whose history a KV v1 mount, which keeps
// one live value and nothing else, has no way to hold.
var versionedSources = map[string]func(fv *fakeVault, path string){
	"several versions": func(fv *fakeVault, path string) {
		fv.setV2(path, map[string]string{"k": "1"}, map[string]string{"k": "2"})
	},
	"a deleted version": func(fv *fakeVault, path string) {
		fv.setV2(path, map[string]string{"k": "1"})
		fv.deleteV2(path, 1)
	},
	"a destroyed version": func(fv *fakeVault, path string) {
		fv.setV2(path, map[string]string{"k": "1"}, map[string]string{"k": "2"})
		fv.destroyV2(path, 1)
	},
	"pruned versions": func(fv *fakeVault, path string) {
		fv.setV2(path, map[string]string{"k": "1"}, map[string]string{"k": "2"})
		fv.trimV2(path, 2)
	},
}

// Every write to a v1 mount replaces the last one, so replaying a history there
// and then deleting the versions that were deleted removes the only copy.
func TestDeepMoveAndCopyRefuseAHistoryAV1MountCannotHold(t *testing.T) {
	for history, seed := range versionedSources {
		for verb, op := range map[string]func(*vault.Vault) error{
			"copy":      func(v *vault.Vault) error { return v.Copy("kv2/t/a", "secret/t/a", deepCopy) },
			"move":      func(v *vault.Vault) error { return v.Move("kv2/t/a", "secret/t/a", deepCopy) },
			"tree copy": func(v *vault.Vault) error { return v.MoveCopyTree("kv2/t", "secret/t", false, deepCopy) },
			"tree move": func(v *vault.Vault) error { return v.MoveCopyTree("kv2/t", "secret/t", true, deepCopy) },
		} {
			t.Run(verb+" of "+history, func(t *testing.T) {
				v, fv := newTestVault(t)
				fv.mountV2("kv2")
				seed(fv, "kv2/t/a")
				//A second secret that would fit on its own must not be moved
				// either: the whole tree goes, or none of it does.
				fv.setV2("kv2/t/b", map[string]string{"k": "fits"})
				fv.set("secret/t/a", map[string]string{"k": "old"})
				before := fv.v2States("kv2/t/a")

				if err := op(v); err == nil {
					t.Error("expected a refusal, got nil")
				}
				if got := mustGetSecret(t, fv, "secret/t/a")["k"]; got != "old" {
					t.Errorf("destination k = %q, want it untouched as %q", got, "old")
				}
				secretAbsent(t, fv, "secret/t/b")
				if got := fv.v2States("kv2/t/a"); !slices.Equal(got, before) {
					t.Errorf("source versions = %v, want %v", got, before)
				}
			})
		}
	}
}

// A single live value is all a v1 mount can hold and it still copies there,
// including one taken by itself from the middle of a history.
func TestCopyToV1StillTakesASingleLiveVersion(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/one", map[string]string{"k": "only"})
	fv.setV2("kv2/many", map[string]string{"k": "1"}, map[string]string{"k": "2"}, map[string]string{"k": "3"})

	if err := v.Copy("kv2/one", "secret/one", deepCopy); err != nil {
		t.Fatalf("deep copy of one version: %v", err)
	}
	if got := mustGetSecret(t, fv, "secret/one")["k"]; got != "only" {
		t.Errorf("secret/one k = %q, want %q", got, "only")
	}

	for from, want := range map[string]string{"kv2/many": "3", "kv2/many^2": "2"} {
		if err := v.Copy(from, "secret/latest", vault.MoveCopyOpts{Quiet: true}); err != nil {
			t.Fatalf("shallow copy of %s: %v", from, err)
		}
		if got := mustGetSecret(t, fv, "secret/latest")["k"]; got != want {
			t.Errorf("after copying %s, k = %q, want %q", from, got, want)
		}
	}
}
