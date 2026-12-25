package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tar that fails must fail the release. The go and tar found first on PATH
// here are stand-ins, so nothing is compiled.
func TestMakeShipitFailsWhenTarDoes(t *testing.T) {
	for name, tc := range map[string]struct {
		tar   string
		fails bool
	}{
		"tar works":         {tar: `for f in "$@"; do case "$f" in artifacts/*) : > "$f";; esac; done` + "\n"},
		"gzip archive only": {tar: `case "$*" in *bz2*) exit 0;; esac; echo "tar: disk full" >&2; exit 1` + "\n", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			bin, dir := t.TempDir(), t.TempDir()
			writeExecutable(t, filepath.Join(bin, "go"),
				`while [ $# -gt 0 ]; do [ "$1" = -o ] && : > "$2"; shift; done`+"\nexit 0\n")
			writeExecutable(t, filepath.Join(bin, "tar"), tc.tar)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

			out, err := runMake(t, dir, "shipit", "VERSION=1.2.3")
			if (err != nil) != tc.fails {
				t.Fatalf("make shipit returned %v, want a failure: %v\n%s", err, tc.fails, out)
			}
			if tc.fails {
				if !strings.Contains(out, "disk full") {
					t.Errorf("make shipit failed for another reason:\n%s", out)
				}
				return
			}
			for _, ext := range []string{"gz", "bz2"} {
				if _, err := os.Stat(filepath.Join(dir, "artifacts", "safe-1.2.3.tar."+ext)); err != nil {
					t.Errorf("no archive: %v\n%s", err, out)
				}
			}
		})
	}
}
