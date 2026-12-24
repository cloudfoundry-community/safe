package vault_test

import "testing"

// An escaped and an unescaped spelling of one name are the same secret. Read as
// two, a reissued authority is signed with the key it is being rid of.
func TestFindSigningCARecognizesAnEscapedSelfAlias(t *testing.T) {
	t.Parallel()
	v, _ := newTestVault(t)
	ca := caNamed(t, "self")
	writeCert(t, v, `secret/x/ca\^b`, ca)

	for certPath, signPath := range map[string]string{
		`secret/x/ca^b`:   `secret/x/ca\^b`,
		`secret/x/ca\^b`:  `secret/x/ca^b`,
		`secret/x/ca\^b/`: `/secret//x/ca^b`,
	} {
		got, path, err := v.FindSigningCA(ca, certPath, signPath)
		if err != nil {
			t.Errorf("FindSigningCA(%s, %s): %v", certPath, signPath, err)
			continue
		}
		if got != ca {
			t.Errorf("FindSigningCA(%s, %s) read a second copy instead of recognizing the alias", certPath, signPath)
		}
		if path != certPath {
			t.Errorf("path = %q, want the certificate's own %q", path, certPath)
		}
	}
}
