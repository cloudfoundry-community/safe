package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// Vault would keep such a name under another one, with the bad bytes replaced,
// so the key could not be found again under the name that was given.
func TestParseKeyVal_RefusesANameThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(file, []byte("v"), 0600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	for name, arg := range map[string]string{
		"value":       "k\xff=v",
		"empty value": "k\xff=",
		"file":        "k\xff@" + file,
		"no file":     "k\xff@",
		"stdin":       "k\xff@-",
		"prompt":      "k\xff",
	} {
		_, _, _, err := parseKeyVal(arg, true)
		if err == nil {
			t.Errorf("%s: the name was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "name") || !strings.Contains(err.Error(), "not valid UTF-8") {
			t.Errorf("%s: the error does not name the problem: %v", name, err)
		}
		if !utf8.ValidString(err.Error()) {
			t.Errorf("%s: the error repeats the raw bytes: %q", name, err)
		}
	}
}

func TestParseKeyVal_AcceptsANameOutsideASCII(t *testing.T) {
	t.Parallel()
	k, v, _, err := parseKeyVal("clé=v", true)
	if err != nil || k != "clé" || v != "v" {
		t.Errorf("got %q=%q and error %v, want clé=v", k, v, err)
	}
}
