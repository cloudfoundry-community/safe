package vault_test

import (
	"slices"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// Moving a secret onto itself writes it and then deletes it. However the path
// is spelled, it has to be refused with the secret left as it was.
func TestMoveRefusesTheSameSecretAsItsDestination(t *testing.T) {
	for name, tc := range map[string]struct{ from, to string }{
		"same spelling":            {"secret/a", "secret/a"},
		"doubled slash":            {"secret//a", "secret/a"},
		"surrounding slashes":      {"secret/a", "/secret/a/"},
		"same key":                 {"secret/a:k", "secret/a:k"},
		"key into its own secret":  {"secret/a:k", "secret/a"},
		"escaped character in key": {`secret/a:x\:y`, "secret/a"},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			want := map[string]string{"k": "1", "x:y": "2"}
			fv.set("secret/a", want)

			if err := v.Move(tc.from, tc.to, vault.MoveCopyOpts{Quiet: true}); err == nil {
				t.Error("expected a refusal, got nil")
			} else if vault.IsNotFound(err) {
				t.Errorf("the refusal reads as a not-found error, which --force hides: %v", err)
			}
			got := mustGetSecret(t, fv, "secret/a")
			if len(got) != len(want) || got["k"] != "1" || got["x:y"] != "2" {
				t.Errorf("secret/a = %v, want it untouched as %v", got, want)
			}
		})
	}
}

func TestDeepMoveAndCopyRefuseTheSameSecretAsTheirDestination(t *testing.T) {
	deep := vault.MoveCopyOpts{Quiet: true, Deep: true, DeletedVersions: true}
	for name, op := range map[string]func(*vault.Vault) error{
		"move": func(v *vault.Vault) error { return v.Move("kv2/a", "kv2//a", deep) },
		//The copy wipes its destination before it writes, so a write that
		// fails halfway would leave neither the source nor the copy.
		"copy": func(v *vault.Vault) error { return v.Copy("kv2/a", "kv2//a", deep) },
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/a", map[string]string{"k": "1"}, map[string]string{"k": "2"})
			fv.deleteV2("kv2/a", 1)

			if err := op(v); err == nil {
				t.Error("expected a refusal, got nil")
			}
			if got := fv.v2States("kv2/a"); !slices.Equal(got, []string{"deleted", "alive"}) {
				t.Errorf("versions = %v, want [deleted alive]", got)
			}
			if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
				t.Errorf("%d requests changed the Vault before the refusal, want 0", n)
			}
		})
	}
}

func TestMoveAndCopyTreeRefuseTheSameRootAsTheirDestination(t *testing.T) {
	for name, move := range map[string]bool{"move": true, "copy": false} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.set("secret/t/a", map[string]string{"k": "1"})
			fv.set("secret/t/b", map[string]string{"k": "2"})

			if err := v.MoveCopyTree("secret/t", "secret/t/", move, vault.MoveCopyOpts{Quiet: true}); err == nil {
				t.Error("expected a refusal, got nil")
			}
			mustGetSecret(t, fv, "secret/t/a")
			mustGetSecret(t, fv, "secret/t/b")
			if n := fv.requestCount(`^(PUT|POST|DELETE) `); n != 0 {
				t.Errorf("%d requests changed the Vault before the refusal, want 0", n)
			}
		})
	}
}

// Working on one secret is still allowed as long as something changes: a key
// can be renamed, and an old version can be copied forward.
func TestMoveAndCopyWithinOneSecretStillWork(t *testing.T) {
	v, fv := newTestVault(t)
	fv.set("secret/a", map[string]string{"k": "1"})
	if err := v.Move("secret/a:k", "secret/a:j", vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("renaming a key: %v", err)
	}
	if got := mustGetSecret(t, fv, "secret/a"); len(got) != 1 || got["j"] != "1" {
		t.Errorf("secret/a = %v, want only j=1", got)
	}

	fv.mountV2("kv2")
	fv.setV2("kv2/a", map[string]string{"k": "old"}, map[string]string{"k": "new"})
	if err := v.Copy("kv2/a^1", "kv2/a", vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("copying an old version forward: %v", err)
	}
	s, err := v.Read("kv2/a")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := s.Get("k"); got != "old" {
		t.Errorf("latest k = %q, want %q", got, "old")
	}
}
