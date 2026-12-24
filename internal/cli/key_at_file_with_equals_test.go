package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// key@FILE was split on an equals sign first, wherever it was, so a file with
// one in its name became part of the key.
func TestParseKeyValReadsAFileWhoseNameHoldsAnEqualsSign(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a=b.pem")
	if err := os.WriteFile(file, []byte("pem"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ arg, key, val string }{
		{"cert@" + file, "cert", "pem"},
		//No such file, so the equals sign is what splits these.
		{"me@example.com=x", "me@example.com", "x"},
		{"cert@" + filepath.Join(dir, "no=such.pem"), "cert@" + filepath.Join(dir, "no"), "such.pem"},
		//A directory is not something to read a value from.
		{"cert@" + dir + "=x", "cert@" + dir, "x"},
		//The equals sign comes first, so what follows it is the value.
		{"cert=x@" + file, "cert", "x@" + file},
	} {
		key, val, missing, err := parseKeyVal(tc.arg, true)
		if err != nil || missing || key != tc.key || val != tc.val {
			t.Errorf("parseKeyVal(%q) = %q, %q, %v, %v; want %q, %q",
				tc.arg, key, val, missing, err, tc.key, tc.val)
		}
	}
}

// The whole of what follows the first at sign has to name the file.
func TestParseKeyValDirectoryNamedLikeTheValueIsNotAFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "example.com=x")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key, val, _, err := parseKeyVal("me@"+dir, true)
	if err != nil || val != "x" {
		t.Errorf("parseKeyVal = %q, %q, %v; want the value x", key, val, err)
	}
}
