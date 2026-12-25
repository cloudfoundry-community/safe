package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runMake runs the repository's Makefile from dir, or from the repository if
// dir is empty, and returns what it printed.
func runMake(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if dir == "" {
		dir = root
	}
	cmd := exec.Command("make", append([]string{"-f", filepath.Join(root, "Makefile")}, args...)...)
	cmd.Dir = dir
	// These tests run under `make test`, whose flags are not meant for them.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return name == "MAKEFLAGS" || name == "MFLAGS" || name == "MAKELEVEL"
	})
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeExecutable(t *testing.T, path, script string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0755); err != nil {
		t.Fatal(err)
	}
}

// The lint target has to be able to fail. Formatting the files itself would
// turn a check into an edit, and pass whatever it was given.
func TestMakeFmtCheckReportsUnformattedFiles(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		source string
		fails  bool
	}{
		"formatted.go":   {source: "package a\n\nvar b = 1\n"},
		"unformatted.go": {source: "package a\nvar   b=1\n", fails: true},
		"broken.go":      {source: "package\n", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(dir, name)
			if err := os.WriteFile(file, []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := runMake(t, "", "fmt-check", "GO_FILES="+file)
			if (err != nil) != tc.fails {
				t.Fatalf("make fmt-check returned %v, want a failure: %v\n%s", err, tc.fails, out)
			}
			if tc.fails && !strings.Contains(out, name) {
				t.Errorf("the output does not name %s:\n%s", name, out)
			}
			after, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != tc.source {
				t.Errorf("make fmt-check changed the file to %q", after)
			}
		})
	}
}

func TestMakeLintChecksFormattingWithoutEditing(t *testing.T) {
	out, err := runMake(t, "", "-n", "lint")
	if err != nil {
		t.Fatalf("make -n lint: %v\n%s", err, out)
	}
	if !strings.Contains(out, "gofmt -l") || strings.Contains(out, "go fmt") {
		t.Errorf("make lint does not check the formatting without editing:\n%s", out)
	}
}
