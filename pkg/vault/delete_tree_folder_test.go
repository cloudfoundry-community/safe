package vault_test

import (
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A folder is not itself a secret, so there is nothing at the root to delete
// once everything beneath it is gone. That is not a failure.
func TestDeleteTreeOfAFolderSucceedsWithDestroyAndAll(t *testing.T) {
	for name, opts := range map[string]vault.DeleteOpts{
		"plain":           {},
		"destroy":         {Destroy: true},
		"all":             {All: true},
		"destroy and all": {Destroy: true, All: true},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/f/a", map[string]string{"k": "1"})
			fv.set("secret/f/a", map[string]string{"k": "1"})
			fv.set("secret/f", map[string]string{"k": "2"})

			for _, root := range []string{"kv2/f", "secret/f"} {
				if err := v.DeleteTree(root, opts); err != nil {
					t.Errorf("DeleteTree(%s): %v", root, err)
				}
			}
			if got := fv.v2States("kv2/f/a"); slices.Contains(got, "alive") {
				t.Errorf("kv2/f/a versions = %v, want none alive", got)
			}
			secretAbsent(t, fv, "secret/f/a")
			secretAbsent(t, fv, "secret/f")
		})
	}
}

// With nothing beneath it either, the root really is missing.
func TestDeleteTreeOfAMissingPathStillFails(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/other", map[string]string{"k": "1"})

	if err := v.DeleteTree("kv2/gone", vault.DeleteOpts{Destroy: true}); !vault.IsNotFound(err) {
		t.Errorf("err = %v, want a not-found error", err)
	}
}
