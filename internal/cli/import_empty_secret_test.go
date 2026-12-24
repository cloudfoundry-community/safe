package cli

// A version 1 export file can hold a secret with nothing in it: export writes
// one for a secret it could not read. Writing an empty secret deletes what is
// at the path, so importing such a file used to destroy live data.

import (
	"strings"
	"testing"
)

func TestImportSkipsAnEmptySecretInAV1File(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/e/no", map[string]string{"k": "live"})

	var err error
	stderr := captureStderr(t, func() {
		err = importInput(t, newTestCLI(t), `{"secret/e/no":{},"secret/e/yes":{"k":"v"}}`)
	})
	if err != nil {
		t.Fatalf("cmdImport: %v", err)
	}
	if kv := fv.get("secret/e/no"); kv["k"] != "live" {
		t.Errorf("secret/e/no = %v, want the live secret left alone", kv)
	}
	if kv := fv.get("secret/e/yes"); kv["k"] != "v" {
		t.Errorf("secret/e/yes = %v, want map[k:v]", kv)
	}
	if strings.Contains(stderr, "wrote secret/e/no\n") {
		t.Errorf("stderr claims the skipped secret was written:\n%s", stderr)
	}
	if !strings.Contains(stderr, "skipping secret/e/no") {
		t.Errorf("stderr does not say secret/e/no was skipped:\n%s", stderr)
	}
}

// A null is not a secret at all. It used to crash a worker partway through,
// with other secrets already written.
func TestImportRefusesANullSecretBeforeWriting(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)

	err := importInput(t, newTestCLI(t), `{"secret/a":{"k":"v"},"secret/n":null}`)
	if err == nil {
		t.Fatal("import accepted a null secret")
	}
	if !strings.Contains(err.Error(), "secret/n") {
		t.Errorf("error = %q, want it to name secret/n", err)
	}
	if kv := fv.get("secret/a"); kv != nil {
		t.Errorf("secret/a = %v, want nothing written", kv)
	}
}
