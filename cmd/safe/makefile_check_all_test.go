package main

import (
	"strings"
	"testing"
)

// check-all promises every check, so it may not run fewer than check does.
func TestMakeCheckAllRunsEverythingCheckRuns(t *testing.T) {
	check, err := runMake(t, "", "-n", "check")
	if err != nil {
		t.Fatalf("make -n check: %v\n%s", err, check)
	}
	all, err := runMake(t, "", "-n", "check-all")
	if err != nil {
		t.Fatalf("make -n check-all: %v\n%s", err, all)
	}
	ran := map[string]bool{}
	for _, line := range strings.Split(all, "\n") {
		ran[line] = true
	}
	for _, line := range strings.Split(check, "\n") {
		if !ran[line] && !strings.Contains(line, "Basic checks passed") {
			t.Errorf("make check-all leaves out %q", line)
		}
	}
}
