package cli

import (
	"strings"
	"testing"
)

// Under --exact a path can turn out to have nothing alive under it and draw
// nothing. In the middle of a list of paths that used to be a crash.
func TestExactTreeSkipsAPathThatDrawsNothing(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/a/x", map[string]string{"k": "v"})
	fv.setV2("secret/b/y", map[string]string{"k": "v"})
	fv.setV2("secret/dead/z", map[string]string{"k": "v"})
	fv.deleteV2("secret/dead/z", 1)

	exactTree := func(paths ...string) string {
		c := newTestCLI(t)
		c.opt.Tree.Exact = true
		return captureStdout(t, func() {
			if err := c.cmdTree("tree", paths...); err != nil {
				t.Fatalf("cmdTree(%v): %v", paths, err)
			}
		})
	}

	got := exactTree("secret/a", "secret/dead", "secret/b")
	if want := exactTree("secret/a", "secret/b"); got != want {
		t.Errorf("tree with an empty path in the middle:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(got, "x") || !strings.Contains(got, "y") {
		t.Errorf("the paths around the empty one are missing:\n%s", got)
	}
}
