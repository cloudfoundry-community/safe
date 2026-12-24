package vault_test

import (
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// When one secret's destination is another secret's source, the entries of a
// recursive move overwrite and delete each other's data in whatever order they
// happen to run. Nothing may be written in that case, however the roots nest.
func TestMoveAndCopyTreeRefuseADestinationThatIsAlsoASource(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to string
		seed     []string
		collides string
	}{
		"into its own subtree": {
			from: "secret/n", to: "secret/n/old",
			seed:     []string{"secret/n/x", "secret/n/old/x"},
			collides: "secret/n/old/x",
		},
		"up into its parent": {
			from: "secret/a/a", to: "secret/a",
			seed:     []string{"secret/a/a/x", "secret/a/a/a/x"},
			collides: "secret/a/a/x",
		},
		"root secret onto a child": {
			from: "secret/d", to: "secret/d/x",
			seed:     []string{"secret/d", "secret/d/x"},
			collides: "secret/d/x",
		},
	} {
		for verb, move := range map[string]bool{"move": true, "copy": false} {
			t.Run(verb+" "+name, func(t *testing.T) {
				v, fv := newTestVault(t)
				for _, path := range tc.seed {
					fv.set(path, map[string]string{"at": path})
				}

				err := v.MoveCopyTree(tc.from, tc.to, move, vault.MoveCopyOpts{Quiet: true})
				if err == nil {
					t.Error("expected a refusal, got nil")
				} else if !strings.Contains(err.Error(), tc.collides) {
					t.Errorf("the refusal does not name %s: %v", tc.collides, err)
				}
				for _, path := range tc.seed {
					if got := mustGetSecret(t, fv, path)["at"]; got != path {
						t.Errorf("%s holds the value from %q, want it untouched", path, got)
					}
				}
				if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
					t.Errorf("%d requests changed the Vault before the refusal, want 0", n)
				}
			})
		}
	}
}

// Nested roots alone are no reason to refuse: with no secret in the way, every
// value arrives and every source is removed.
func TestMoveTreeBetweenNestedRootsWithoutACollision(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to string
		moves    map[string]string
	}{
		"into its own subtree": {
			from: "secret/n", to: "secret/n/old",
			moves: map[string]string{
				"secret/n/x":     "secret/n/old/x",
				"secret/n/sub/y": "secret/n/old/sub/y",
			},
		},
		"up into its parent": {
			from: "secret/a/b", to: "secret/a",
			moves: map[string]string{
				"secret/a/b/x":     "secret/a/x",
				"secret/a/b/sub/y": "secret/a/sub/y",
			},
		},
		"roots sharing a prefix": {
			from: "secret/a/b", to: "secret/a/bc",
			moves: map[string]string{"secret/a/b/x": "secret/a/bc/x"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			for from := range tc.moves {
				fv.set(from, map[string]string{"at": from})
			}

			if err := v.MoveCopyTree(tc.from, tc.to, true, vault.MoveCopyOpts{Quiet: true}); err != nil {
				t.Fatalf("MoveCopyTree: %v", err)
			}
			for from, to := range tc.moves {
				secretAbsent(t, fv, from)
				if got := mustGetSecret(t, fv, to)["at"]; got != from {
					t.Errorf("%s holds the value from %q, want %q", to, got, from)
				}
			}
		})
	}
}
