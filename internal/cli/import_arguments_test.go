package cli

import (
	"strings"
	"testing"
)

// Import reads standard input. Given a file name it used to ignore the name
// and wait on standard input without a word. Scripts do name a path here, so
// it warns and carries on.
func TestImportWarnsAboutArguments(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	withStdin(t, `{"secret/a":{"k":"v"}}`)

	var err error
	stderr := captureStderr(t, func() {
		err = newTestCLI(t).cmdImport("import", "backup.json")
	})
	if err != nil {
		t.Fatalf("import returned %v", err)
	}
	if !strings.Contains(stderr, "backup.json") || !strings.Contains(stderr, "standard input") {
		t.Errorf("stderr does not name the ignored argument and standard input:\n%s", stderr)
	}
	if kv := fv.get("secret/a"); kv["k"] != "v" {
		t.Errorf("secret/a = %v, want it written", kv)
	}
}
