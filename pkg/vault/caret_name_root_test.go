package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A caret and a number at the end of a name are part of the name once the path
// has been parsed. Taking them for a version looked up another secret.
func TestWalkRootedAtANameThatLooksLikeAVersion(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/d^2/x", map[string]string{"k": "1"})
	fv.setV2("kv2/s^2", map[string]string{"k": "2"})
	fv.set("secret/d^2/x", map[string]string{"k": "1"})
	fv.set("secret/s^2", map[string]string{"k": "2"})

	for root, want := range map[string]string{
		"kv2/d^2":    "kv2/d^2/x",
		"kv2/s^2":    "kv2/s^2",
		"secret/d^2": "secret/d^2/x",
		"secret/s^2": "secret/s^2",
	} {
		got, err := v.ConstructSecrets(root, vault.TreeOpts{FetchKeys: true})
		if err != nil {
			t.Errorf("ConstructSecrets(%s): %v", root, err)
			continue
		}
		if len(got) != 1 || got[0].Path != want {
			t.Errorf("ConstructSecrets(%s) = %+v, want only %s", root, got, want)
		}
	}
}

func TestCopyMoveAndDeleteANameThatLooksLikeAVersion(t *testing.T) {
	for _, mount := range []string{"kv2", "secret"} {
		t.Run(mount, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			seed := func(path string) {
				if mount == "kv2" {
					fv.setV2(path, map[string]string{"k": "1"})
					return
				}
				fv.set(path, map[string]string{"k": "1"})
			}
			seed(mount + "/s^2")
			seed(mount + "/d^2/x")
			quiet := vault.MoveCopyOpts{Quiet: true}

			if err := v.Copy(mount+`/s\^2`, mount+"/copy", quiet); err != nil {
				t.Errorf("Copy: %v", err)
			}
			if err := v.Move(mount+`/s\^2`, mount+`/t\^3`, quiet); err != nil {
				t.Errorf("Move: %v", err)
			}
			if err := v.MoveCopyTree(mount+`/d\^2`, mount+`/e\^4`, true, quiet); err != nil {
				t.Errorf("MoveCopyTree: %v", err)
			}
			for _, path := range []string{"/copy", `/t\^3`, `/e\^4/x`} {
				if s, err := v.Read(mount + path); err != nil || s.Get("k") != "1" {
					t.Errorf("Read(%s%s) = %v, %v, want k=1", mount, path, s.Get("k"), err)
				}
			}
			if err := v.DeleteTree(mount+`/e\^4`, vault.DeleteOpts{}); err != nil {
				t.Errorf("DeleteTree: %v", err)
			}
			if _, err := v.Read(mount + `/e\^4/x`); !vault.IsNotFound(err) {
				t.Errorf("Read after DeleteTree: err = %v, want not found", err)
			}
		})
	}
}
