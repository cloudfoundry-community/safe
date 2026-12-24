package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// The Vault root is an empty path, so there is no prefix to replace and the
// destination root has to be joined on with a slash.
func TestCopyTreeFromTheVaultRoot(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mount("other", "kv")
	fv.set("secret/a", map[string]string{"k": "1"})
	fv.set("other/b/c", map[string]string{"k": "2"})

	if err := v.MoveCopyTree("/", "secret/backup", false, vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("MoveCopyTree: %v", err)
	}
	for path, want := range map[string]string{
		"secret/a":                "1",
		"other/b/c":               "2",
		"secret/backup/secret/a":  "1",
		"secret/backup/other/b/c": "2",
	} {
		if got := mustGetSecret(t, fv, path)["k"]; got != want {
			t.Errorf("%s k = %q, want %q", path, got, want)
		}
	}
	secretAbsent(t, fv, "secret/backupsecret/a")
}

func TestCopyTreeFromTheVaultRootHonorsNoClobber(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mount("other", "kv")
	fv.set("other/b", map[string]string{"k": "new"})
	fv.set("secret/backup/other/b", map[string]string{"k": "old"})

	if err := v.MoveCopyTree("/", "secret/backup", false, vault.MoveCopyOpts{Quiet: true, SkipIfExists: true}); err != nil {
		t.Fatalf("MoveCopyTree: %v", err)
	}
	if got := mustGetSecret(t, fv, "secret/backup/other/b")["k"]; got != "old" {
		t.Errorf("k = %q, want it untouched as %q", got, "old")
	}
}

// Copying to the root turns what is under the source into mount paths, and a
// secret at the source root lands on the destination root itself.
func TestCopyTreeToTheVaultRootAndOntoItsOwnName(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mount("other", "kv")
	fv.set("secret/backup/other/b", map[string]string{"k": "1"})
	fv.set(`secret/x:y`, map[string]string{"k": "2"})
	fv.set(`secret/x:y/z^1`, map[string]string{"k": "3"})

	if err := v.MoveCopyTree("secret/backup", "/", false, vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("copy to the root: %v", err)
	}
	mustGetSecret(t, fv, "other/b")

	if err := v.MoveCopyTree(`secret/x\:y`, `other/p^q`, false, vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("copy of names that need escaping: %v", err)
	}
	mustGetSecret(t, fv, "other/p^q")
	mustGetSecret(t, fv, "other/p^q/z^1")
}
