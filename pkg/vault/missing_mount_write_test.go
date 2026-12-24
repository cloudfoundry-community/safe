package vault_test

import (
	"strings"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// Vault answers a write with a 404 only when no mount handles the path. Saying
// that the secret does not exist sends the reader after the wrong thing.
func TestWritingToAMissingMountNamesTheMount(t *testing.T) {
	for name, op := range map[string]func(v *vault.Vault, s *vault.Secret) error{
		"write": func(v *vault.Vault, s *vault.Secret) error { return v.Write("nomount/x", s) },
		"update": func(v *vault.Vault, s *vault.Secret) error {
			_, err := v.Update("nomount/x", func(*vault.Secret, bool) (*vault.Secret, bool, error) { return s, true, nil })
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, _ := newTestVault(t)
			s := vault.NewSecret()
			if err := s.Set("k", "1", false); err != nil {
				t.Fatal(err)
			}

			err := op(v, s)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), "mount") || !strings.Contains(err.Error(), "nomount/x") {
				t.Errorf("the error does not say that no mount handles nomount/x: %v", err)
			}
			if vault.IsNotFound(err) {
				t.Errorf("the error reads as a missing secret, which --force hides: %v", err)
			}
		})
	}
}
