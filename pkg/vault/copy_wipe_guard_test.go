package vault_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// newDeepCopyVault seeds a two-version source and a one-version destination.
func newDeepCopyVault(t *testing.T) (*vault.Vault, *fakeVault) {
	t.Helper()
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"k": "1"}, map[string]string{"k": "2"})
	fv.setV2("kv2/dst", map[string]string{"k": "old"})
	return v, fv
}

// A deep copy wipes its destination before it writes. When Vault says the token
// cannot do that write, the destination has to survive.
func TestDeepCopyKeepsADestinationTheTokenCannotWrite(t *testing.T) {
	for name, caps := range map[string][]string{
		"denied":            {"deny"},
		"read only":         {"read", "list"},
		"update not create": {"read", "update"},
		//The second version is an update of the first.
		"create not update": {"create", "read"},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newDeepCopyVault(t)
			fv.setCapabilities("kv2/data/dst", caps...)

			err := v.Copy("kv2/src", "kv2/dst", deepCopy)
			if err == nil {
				t.Error("expected a refusal, got nil")
			} else if !strings.Contains(err.Error(), "kv2/dst") {
				t.Errorf("the refusal does not name the destination: %v", err)
			}
			if got := fv.v2States("kv2/dst"); !slices.Equal(got, []string{"alive"}) {
				t.Errorf("destination versions = %v, want the one it had", got)
			}
			if n := fv.requestCount(`^DELETE `); n != 0 {
				t.Errorf("%d deletes were sent before the refusal, want 0", n)
			}
		})
	}
}

func TestDeepCopyGoesAheadWhenTheTokenCanWrite(t *testing.T) {
	for name, caps := range map[string][]string{
		"root":              {"root"},
		"create and update": {"create", "update"},
		//No answer at all: the lookup failing says nothing about the write.
		"lookup unavailable": nil,
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newDeepCopyVault(t)
			if caps != nil {
				fv.setCapabilities("kv2/data/dst", caps...)
			}

			if err := v.Copy("kv2/src", "kv2/dst", deepCopy); err != nil {
				t.Fatalf("Copy: %v", err)
			}
			if got := fv.v2States("kv2/dst"); !slices.Equal(got, []string{"alive", "alive"}) {
				t.Errorf("destination versions = %v, want [alive alive]", got)
			}
		})
	}
}

// One version only ever creates, and on a KV v1 mount the policy path has no
// data/ in it.
func TestDeepCopyNeedsOnlyCreateForASingleVersion(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"k": "1"})
	fv.setCapabilities("kv2/data/dst", "create")
	fv.setCapabilities("secret/dst", "create")

	for _, dst := range []string{"kv2/dst", "secret/dst"} {
		if err := v.Copy("kv2/src", dst, deepCopy); err != nil {
			t.Errorf("Copy to %s: %v", dst, err)
		}
	}
}

// A write that fails once the wipe is done cannot be undone, so the error has
// to say what was lost.
func TestDeepCopySaysTheDestinationWasWipedWhenAWriteFails(t *testing.T) {
	for name, tc := range map[string]struct{ trim, accepted int }{
		"first version":  {accepted: 0},
		"second version": {accepted: 1},
		"padding":        {trim: 2, accepted: 0},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newDeepCopyVault(t)
			if tc.trim > 0 {
				fv.trimV2("kv2/src", uint(tc.trim))
			}
			fv.refuseWritesAfter("kv2/dst", tc.accepted)

			err := v.Copy("kv2/src", "kv2/dst", deepCopy)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), "already destroyed") {
				t.Errorf("the error does not say the earlier versions are gone: %v", err)
			}
		})
	}
}
