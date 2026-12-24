package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

func TestCanonicalizeLeavesNoSlashAtEitherEnd(t *testing.T) {
	for in, want := range map[string]string{
		"secret/foo":         "secret/foo",
		"/secret/foo/":       "secret/foo",
		"secret/foo//":       "secret/foo",
		"//secret/foo":       "secret/foo",
		"///secret//foo////": "secret/foo",
		"/":                  "",
		"//":                 "",
		"///":                "",
		"":                   "",
	} {
		if got := vault.Canonicalize(in); got != want {
			t.Errorf("Canonicalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// A slash left on a root became part of the prefix a recursive move replaces,
// so foo/x moved to bar arrived at barx.
func TestMoveTreeWithDoubledTrailingSlashes(t *testing.T) {
	v, fv := newTestVault(t)
	fv.set("secret/foo/x", map[string]string{"k": "1"})

	if err := v.MoveCopyTree("secret/foo//", "secret/bar", true, vault.MoveCopyOpts{Quiet: true}); err != nil {
		t.Fatalf("MoveCopyTree: %v", err)
	}
	secretAbsent(t, fv, "secret/foo/x")
	secretAbsent(t, fv, "secret/barx")
	mustGetSecret(t, fv, "secret/bar/x")
}
