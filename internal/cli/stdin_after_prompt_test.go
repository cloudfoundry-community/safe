package cli

import "testing"

// A prompt reads ahead on standard input. What it had already taken in was out
// of reach of key@-, which stored an empty value instead.
func TestSetReadsTheRestOfStdinAfterAPrompt(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	withStdin(t, "pw\npw\nrest\n")

	c := newTestCLI(t)
	c.opt.Quiet = true
	if err := c.cmdSet("set", "secret/x", "pw", "other@-"); err != nil {
		t.Fatalf("cmdSet: %v", err)
	}
	if kv := fv.get("secret/x"); kv["pw"] != "pw" || kv["other"] != "rest\n" {
		t.Errorf("secret/x = %q, want pw and the rest of standard input", kv)
	}
}

func TestImportReadsTheRestOfStdinAfterAPrompt(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	withStdin(t, "answer\n"+`{"secret/a":{"k":"v"}}`)

	c := newTestCLI(t)
	if got, err := pr("label", false, true); err != nil || got != "answer" {
		t.Fatalf("pr = %q, %v", got, err)
	}
	if err := c.cmdImport("import"); err != nil {
		t.Fatalf("cmdImport: %v", err)
	}
	if kv := fv.get("secret/a"); kv["k"] != "v" {
		t.Errorf("secret/a = %v, want map[k:v]", kv)
	}
}

func TestExpandValueArgReadsTheRestOfStdinAfterAPrompt(t *testing.T) {
	withStdin(t, "answer\nrest")
	if got, err := pr("label", false, true); err != nil || got != "answer" {
		t.Fatalf("pr = %q, %v", got, err)
	}
	if got, err := expandValueArg("@-"); err != nil || got != "rest" {
		t.Errorf("expandValueArg(@-) = %q, %v, want the rest of standard input", got, err)
	}
}
