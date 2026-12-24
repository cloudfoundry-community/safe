package rc

import (
	"os"
	"path/filepath"
	"testing"
)

// deleteCurrent registers a target the way safe does, lets edit change the
// files it wrote, and then deletes the target. It returns the path of
// ~/.vault-token.
func deleteCurrent(t *testing.T, manage bool, edit func(tokenFile string)) string {
	t.Helper()
	tokenFile := filepath.Join(setHome(t), ".vault-token")
	if err := Update(func(c *Config) error {
		c.Options.ManageVaultToken = manage
		if err := c.SetTarget("alpha", Vault{URL: "https://alpha.example.com"}); err != nil {
			return err
		}
		return c.SetTokenFor("alpha", "token-alpha")
	}); err != nil {
		t.Fatalf("registering the target: %v", err)
	}
	if edit != nil {
		edit(tokenFile)
	}
	if err := Update(func(c *Config) error {
		delete(c.Vaults, "alpha")
		c.Current = ""
		return nil
	}); err != nil {
		t.Fatalf("deleting the target: %v", err)
	}
	if _, err := os.Stat(svtoken()); !os.IsNotExist(err) {
		t.Errorf("~/.svtoken is still there (stat error: %v)", err)
	}
	return tokenFile
}

// With no target selected, Apply falls back to ~/.vault-token and sends it to
// whatever VAULT_ADDR names, so a deleted target's token must not stay there.
func TestDeletingTheCurrentTargetRemovesItsVaultToken(t *testing.T) {
	tokenFile := deleteCurrent(t, true, nil)
	if _, err := os.Stat(tokenFile); !os.IsNotExist(err) {
		t.Errorf("~/.vault-token is still there (stat error: %v)", err)
	}

	clearVaultEnv(t)
	t.Setenv("VAULT_ADDR", "https://elsewhere.example.com")
	if _, err := Apply(""); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := os.Getenv("VAULT_TOKEN"); got != "" {
		t.Errorf("Apply picked up %q from a deleted target", got)
	}
}

// ~/.vault-token is the Vault CLI's file too. Whatever safe did not write
// there is not safe's to remove.
func TestDeletingTheCurrentTargetKeepsAForeignVaultToken(t *testing.T) {
	t.Run("written by another tool since", func(t *testing.T) {
		tokenFile := deleteCurrent(t, true, func(tokenFile string) {
			writeFile(t, tokenFile, "from-vault-login")
		})
		if got := readFile(t, tokenFile); got != "from-vault-login" {
			t.Errorf("~/.vault-token = %q, want it untouched", got)
		}
	})

	t.Run("nothing says which token safe wrote", func(t *testing.T) {
		tokenFile := deleteCurrent(t, true, func(string) {
			if err := os.Remove(svtoken()); err != nil {
				t.Fatalf("removing ~/.svtoken: %v", err)
			}
		})
		if got := readFile(t, tokenFile); got != "token-alpha" {
			t.Errorf("~/.vault-token = %q, want it untouched", got)
		}
	})

	t.Run("not managed by safe", func(t *testing.T) {
		tokenFile := deleteCurrent(t, false, func(tokenFile string) {
			writeFile(t, tokenFile, "token-alpha")
		})
		if got := readFile(t, tokenFile); got != "token-alpha" {
			t.Errorf("~/.vault-token = %q, want it untouched", got)
		}
	})
}
