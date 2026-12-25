package vault_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// Moving an old version onto its own secret makes it the latest one and deletes
// it where it was. That is a change, unlike moving a secret onto itself.
func TestMoveBringsAnOldVersionForward(t *testing.T) {
	for name, tc := range map[string]struct {
		from string
		want []string
		k    string
	}{
		"oldest": {"kv2/a^1", []string{"deleted", "alive", "alive"}, "1"},
		"latest": {"kv2//a^2", []string{"alive", "deleted", "alive"}, "2"},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
			//The delete is what loses the value if it goes first.
			deletes := 0
			fv.afterRequest(`^DELETE |^(PUT|POST) /v1/kv2/delete/`, 0, func() {
				deletes++
				if n := fv.requestCount(`^(PUT|POST) /v1/kv2/data/a`); n != 1 {
					t.Errorf("the old version was deleted after %d writes, want 1", n)
				}
			})

			if err := v.Move(tc.from, "kv2/a", vault.MoveCopyOpts{Quiet: true}); err != nil {
				t.Fatalf("Move: %v", err)
			}
			if deletes != 1 {
				t.Errorf("%d deletes, want 1", deletes)
			}
			if got := fv.v2States("kv2/a"); !slices.Equal(got, tc.want) {
				t.Errorf("versions = %v, want %v", got, tc.want)
			}
			s, err := v.Read("kv2/a")
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if got := s.Get("k"); got != tc.k {
				t.Errorf("latest k = %q, want %q", got, tc.k)
			}
		})
	}
}

// A write that fails has to leave the version it was read from.
func TestMoveOfAnOldVersionKeepsItWhenTheWriteFails(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.refuseWritesAfter("kv2/a", 0)

	if err := v.Move("kv2/a^1", "kv2/a", vault.MoveCopyOpts{Quiet: true}); err == nil {
		t.Error("expected the refused write to be reported, got nil")
	}
	if n := fv.requestCount(`^(PUT|POST) /v1/kv2/data/a`); n != 1 {
		t.Errorf("%d writes, want the one that was refused", n)
	}
	if got := fv.v2States("kv2/a"); !slices.Equal(got, []string{"alive", "alive"}) {
		t.Errorf("versions = %v, want [alive alive]", got)
	}
}

// A mount keeps only so many versions, so the write can push out the very one
// being moved. The move is then complete with nothing left to delete.
func TestMoveOfAVersionTheWritePushesOut(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.afterRequest(`^(PUT|POST) /v1/kv2/data/a`, 1, func() { fv.trimV2("kv2/a", 2) })

	if err := v.Move("kv2/a^1", "kv2/a", vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("Move: %v", err)
	}
	s, err := v.Read("kv2/a")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := s.Get("k"); got != "1" {
		t.Errorf("latest k = %q, want 1", got)
	}
}

// KV v1 has one value, and version 1 is another name for it. Deleting it would
// leave nothing.
func TestMoveRefusesTheOnlyVersionOfAKVv1Secret(t *testing.T) {
	v, fv := newTestVault(t)
	fv.set("secret/a", map[string]string{"k": "1"})

	err := v.Move("secret/a^1", "secret/a", vault.MoveCopyOpts{Quiet: true})
	if err == nil || !strings.Contains(err.Error(), "they are the same") {
		t.Errorf("error = %v, want a refusal", err)
	}
	if got := mustGetSecret(t, fv, "secret/a")["k"]; got != "1" {
		t.Errorf("k = %q, want it untouched", got)
	}
}

func TestMoveOfAnOldVersionHonorsNoClobber(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})

	if err := v.Move("kv2/a^1", "kv2/a", vault.MoveCopyOpts{Quiet: true, SkipIfExists: true}); err != nil {
		t.Fatalf("Move: %v", err)
	}
	if got := fv.v2States("kv2/a"); !slices.Equal(got, []string{"alive", "alive"}) {
		t.Errorf("versions = %v, want [alive alive]", got)
	}
}
