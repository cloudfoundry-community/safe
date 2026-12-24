package vault_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A token can be allowed to see that a secret exists and not to read it. A
// copy then has nothing to write, and must say so instead of replacing the
// destination with an empty secret and, for a move, removing the source.
func TestCopyAndMoveFailBeforeWritingWhenTheSourceDataIsForbidden(t *testing.T) {
	for name, opts := range map[string]vault.MoveCopyOpts{
		"shallow": {Quiet: true},
		"deep":    {Quiet: true, Deep: true, DeletedVersions: true},
	} {
		for verb, op := range map[string]func(*vault.Vault, string, string, vault.MoveCopyOpts) error{
			"copy": (*vault.Vault).Copy,
			"move": (*vault.Vault).Move,
		} {
			t.Run(name+" "+verb, func(t *testing.T) {
				v, fv := newTestVault(t)
				fv.mountV2("kv2")
				fv.setV2("kv2/src", map[string]string{"k": "1"}, map[string]string{"k": "2"})
				fv.setV2("kv2/dst", map[string]string{"k": "old"})
				fv.forbidData("kv2/src")

				err := op(v, "kv2/src", "kv2/dst", opts)
				if err == nil {
					t.Error("expected an error, got nil")
				} else if !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "kv2/src") {
					t.Errorf("the error does not say which secret was denied: %v", err)
				}
				if got := fv.v2States("kv2/src"); !slices.Equal(got, []string{"alive", "alive"}) {
					t.Errorf("source versions = %v, want [alive alive]", got)
				}
				if got := fv.v2States("kv2/dst"); !slices.Equal(got, []string{"alive"}) {
					t.Errorf("destination versions = %v, want only the one it had", got)
				}
				if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
					t.Errorf("%d requests changed the Vault before the error, want 0", n)
				}
			})
		}
	}
}
