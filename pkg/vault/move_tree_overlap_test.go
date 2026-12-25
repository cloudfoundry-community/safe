package vault_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// overlappingTrees are recursions in which one secret's destination is another
// secret's source.
var overlappingTrees = map[string]struct {
	from, to string
	seed     []string
	collides string
	// copied is where each seeded secret's value is after a copy.
	copied map[string]string
}{
	"into its own subtree": {
		from: "n", to: "n/old",
		seed:     []string{"n/x", "n/old/x"},
		collides: "n/old/x",
		copied:   map[string]string{"n/x": "n/x", "n/old/x": "n/x", "n/old/old/x": "n/old/x"},
	},
	"up into its parent": {
		from: "a/a", to: "a",
		seed:     []string{"a/a/x", "a/a/a/x"},
		collides: "a/a/x",
		copied:   map[string]string{"a/x": "a/a/x", "a/a/x": "a/a/a/x", "a/a/a/x": "a/a/a/x"},
	},
	"root secret onto a child": {
		from: "d", to: "d/x",
		seed:     []string{"d", "d/x"},
		collides: "d/x",
		copied:   map[string]string{"d": "d", "d/x": "d", "d/x/x": "d/x"},
	},
}

// The entries of a recursive move overwrite and delete each other's data in
// whatever order they happen to run when they overlap. Nothing may be written in
// that case, however the roots nest.
func TestMoveTreeRefusesADestinationThatIsAlsoASource(t *testing.T) {
	for name, tc := range overlappingTrees {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			for _, path := range tc.seed {
				fv.set("secret/"+path, map[string]string{"at": path})
			}

			err := v.MoveCopyTree("secret/"+tc.from, "secret/"+tc.to, true, vault.MoveCopyOpts{Quiet: true})
			if err == nil {
				t.Error("expected a refusal, got nil")
			} else if !strings.Contains(err.Error(), "secret/"+tc.collides) {
				t.Errorf("the refusal does not name %s: %v", tc.collides, err)
			}
			for _, path := range tc.seed {
				if got := mustGetSecret(t, fv, "secret/"+path)["at"]; got != path {
					t.Errorf("%s holds the value from %q, want it untouched", path, got)
				}
			}
			if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
				t.Errorf("%d requests changed the Vault before the refusal, want 0", n)
			}
		})
	}
}

// A copy has every value in hand before it writes the first one and removes no
// source, so an overlap costs it nothing. Copying a tree into itself twice is
// the ordinary way to come by one.
func TestCopyTreeAllowsADestinationThatIsAlsoASource(t *testing.T) {
	for name, tc := range overlappingTrees {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			for _, path := range tc.seed {
				fv.set("secret/"+path, map[string]string{"at": path})
			}

			if err := v.MoveCopyTree("secret/"+tc.from, "secret/"+tc.to, false, vault.MoveCopyOpts{Quiet: true}); err != nil {
				t.Fatalf("MoveCopyTree: %v", err)
			}
			for path, from := range tc.copied {
				if got := mustGetSecret(t, fv, "secret/"+path)["at"]; got != from {
					t.Errorf("%s holds the value from %q, want %q", path, got, from)
				}
			}
			assertReadsComeBeforeWrites(t, fv)
		})
	}
}

// A deep copy wipes each destination, and here that is a source. Every version
// of it, deleted ones included, has to have been read by then.
func TestDeepCopyTreeAllowsADestinationThatIsAlsoASource(t *testing.T) {
	for name, tc := range overlappingTrees {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			for _, path := range tc.seed {
				fv.setV2("kv2/"+path, map[string]string{"at": path, "n": "1"}, map[string]string{"at": path, "n": "2"})
				fv.deleteV2("kv2/"+path, 1)
			}

			if err := v.MoveCopyTree("kv2/"+tc.from, "kv2/"+tc.to, false, deepCopy); err != nil {
				t.Fatalf("MoveCopyTree: %v", err)
			}
			for path, from := range tc.copied {
				if got := fv.v2States("kv2/" + path); !slices.Equal(got, []string{"deleted", "alive"}) {
					t.Errorf("%s versions = %v, want [deleted alive]", path, got)
					continue
				}
				if err := v.UndeleteVersions("kv2/"+path, []uint{1}); err != nil {
					t.Fatalf("UndeleteVersions: %v", err)
				}
				for n, want := range map[uint64]string{1: "1", 2: "2"} {
					s, err := v.Read(vault.EncodePath("kv2/"+path, "", n))
					if err != nil {
						t.Errorf("reading version %d of %s: %v", n, path, err)
						continue
					}
					if s.Get("at") != from || s.Get("n") != want {
						t.Errorf("version %d of %s is n=%s of %q, want n=%s of %q", n, path, s.Get("n"), s.Get("at"), want, from)
					}
				}
			}
		})
	}
}

// Without DeletedVersions a deep copy leaves deleted versions unread, and wiping
// one that is also a source would lose it.
func TestDeepCopyTreeRefusesAnOverlapWhenDeletedVersionsAreNotRead(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	for _, path := range []string{"kv2/n/x", "kv2/n/old/x"} {
		fv.setV2(path, map[string]string{"k": "1"}, map[string]string{"k": "2"})
		fv.deleteV2(path, 1)
	}

	err := v.MoveCopyTree("kv2/n", "kv2/n/old", false, vault.MoveCopyOpts{Quiet: true, Deep: true})
	if err == nil {
		t.Error("expected a refusal, got nil")
	}
	if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
		t.Errorf("%d requests changed the Vault before the refusal, want 0", n)
	}
}

// assertReadsComeBeforeWrites fails if any secret was read after the first write.
func assertReadsComeBeforeWrites(t *testing.T, fv *fakeVault) {
	t.Helper()
	fv.mu.RLock()
	defer fv.mu.RUnlock()
	wrote := ""
	for _, line := range fv.reqLog {
		switch {
		case strings.HasPrefix(line, "GET /v1/secret/"):
			if wrote != "" {
				t.Errorf("%s came after %s", line, wrote)
			}
		case !strings.HasPrefix(line, "GET ") && wrote == "":
			wrote = line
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
