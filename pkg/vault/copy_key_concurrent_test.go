package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// Copying one key into an existing secret writes the whole secret back. A key
// another client adds between that read and that write has to survive.
func TestCopyAndMoveOfAKeyKeepAConcurrentWrite(t *testing.T) {
	for name, op := range map[string]func(*vault.Vault) error{
		"copy": func(v *vault.Vault) error {
			return v.Copy("kv2/src:x", "kv2/dst", vault.MoveCopyOpts{Quiet: true})
		},
		"move": func(v *vault.Vault) error {
			return v.Move("kv2/src:x", "kv2/dst:x", vault.MoveCopyOpts{Quiet: true})
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/src", map[string]string{"x": "1", "other": "2"})
			fv.setV2("kv2/dst", map[string]string{"mine": "a"})
			fv.afterRequest(`^GET /v1/kv2/data/dst`, 1, func() {
				fv.setV2("kv2/dst", map[string]string{"mine": "a", "theirs": "b"})
			})

			if err := op(v); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			s, err := v.Read("kv2/dst")
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			for key, want := range map[string]string{"mine": "a", "theirs": "b", "x": "1"} {
				if got := s.Get(key); got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
		})
	}
}

// A destination that is missing, deleted, or on a KV v1 mount takes the key as
// it always did.
func TestCopyOfAKeyIntoOtherDestinations(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"x": "1"})
	fv.setV2("kv2/deleted", map[string]string{"gone": "g"})
	fv.deleteV2("kv2/deleted", 1)
	fv.set("secret/dst", map[string]string{"mine": "a"})

	for dst, want := range map[string]int{"kv2/missing": 1, "kv2/deleted": 1, "secret/dst": 2, "secret/missing:y": 1} {
		if err := v.Copy("kv2/src:x", dst, vault.MoveCopyOpts{Quiet: true}); err != nil {
			t.Errorf("Copy to %s: %v", dst, err)
			continue
		}
		path, key, _ := vault.ParsePath(dst)
		if key == "" {
			key = "x"
		}
		s, err := v.Read(path)
		if err != nil {
			t.Errorf("Read %s: %v", path, err)
			continue
		}
		if s.Get(key) != "1" || len(s.Keys()) != want {
			t.Errorf("%s has keys %v with %s=%q, want %d key(s) with it set to 1", path, s.Keys(), key, s.Get(key), want)
		}
	}
}
