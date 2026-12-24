package vault_test

import (
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A name that needs escaping is still a folder, and working on it as a secret
// has to fail in a way that rm --force does not hide.
func TestDeletingAFolderWithAnEscapedNameSaysItIsAFolder(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	for _, folder := range []string{"plain", "e^2", "a:b"} {
		fv.set("secret/"+folder+"/x", map[string]string{"k": "1"})
		fv.setV2("kv2/"+folder+"/x", map[string]string{"k": "1"})
	}

	for _, mount := range []string{"secret/", "kv2/"} {
		for _, folder := range []string{"plain", `e\^2`, `a\:b`} {
			err := v.Delete(mount+folder, vault.DeleteOpts{})
			if err == nil {
				t.Errorf("Delete(%s%s) succeeded, want an error", mount, folder)
				continue
			}
			if !strings.Contains(err.Error(), "folder") {
				t.Errorf("Delete(%s%s) = %v, want it to name a folder", mount, folder, err)
			}
			if vault.IsNotFound(err) {
				t.Errorf("Delete(%s%s) reads as not-found, which --force hides", mount, folder)
			}
		}
	}
}

// A key of a secret that does not exist is missing, even when a folder has the
// secret's name.
func TestDeletingAKeyUnderAFolderNameIsNotFound(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.set("secret/f/x", map[string]string{"k": "1"})
	fv.setV2("kv2/f/x", map[string]string{"k": "1"})

	for _, path := range []string{"secret/f:key", "kv2/f:key"} {
		if err := v.Delete(path, vault.DeleteOpts{}); !vault.IsNotFound(err) {
			t.Errorf("Delete(%s) = %v, want a not-found error", path, err)
		}
	}
}
