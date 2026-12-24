package rc

import (
	"path/filepath"
	"testing"
)

// A target with nothing under it decodes to a nil *Vault, which everything
// that ranges over the targets would dereference.
func TestReadDropsATargetWithNoBody(t *testing.T) {
	for name, body := range map[string]string{
		"with a version":    "version: 1\n",
		"without a version": "",
	} {
		t.Run(name, func(t *testing.T) {
			home := setHome(t)
			writeFile(t, filepath.Join(home, ".saferc"), body+`current: alpha
vaults:
  alpha:
    url: https://alpha.example.com
    token: token-alpha
  empty:
`)
			c, err := Read()
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if _, found := c.Vaults["empty"]; found {
				t.Error("the target with no body was kept")
			}
			if v := c.Vaults["alpha"]; v == nil || v.Token != "token-alpha" {
				t.Errorf("alpha = %+v, want it intact", v)
			}
			// Looking a target up by its address visits every entry.
			if _, ok, err := c.Find("https://nowhere.example.com"); ok || err != nil {
				t.Errorf("Find = %v, %v, want no match and no error", ok, err)
			}
		})
	}
}

// The version line is easy to lose in a hand edit. The vaults key still says
// that the file is not in the old format, whose conversion knows nothing of
// that key and would drop every target with its token.
func TestUpdateKeepsTargetsWhenTheVersionIsMissing(t *testing.T) {
	home := setHome(t)
	writeFile(t, filepath.Join(home, ".saferc"), `current: alpha
vaults:
  alpha:
    url: https://alpha.example.com
    token: token-alpha
options:
  manage_vault_token: false
`)
	if err := Update(func(c *Config) error {
		return c.SetTarget("beta", Vault{URL: "https://beta.example.com"})
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}

	c, err := Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if v := c.Vaults["alpha"]; v == nil || v.Token != "token-alpha" {
		t.Errorf("alpha = %+v, want it intact", v)
	}
	if c.Vaults["beta"] == nil || c.Current != "beta" {
		t.Errorf("beta was not added and selected: %+v", c)
	}
	if c.Version != 1 {
		t.Errorf("version = %d after the write, want 1", c.Version)
	}
}
