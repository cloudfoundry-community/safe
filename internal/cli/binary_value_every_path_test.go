package cli

// key@FILE and key@- refuse a value that is not valid UTF-8. The other ways of
// handing safe a value used to let it through, and Vault kept something else.

import (
	"strings"
	"testing"
)

// assertRefusesBinary fails unless err refuses a value that is not UTF-8,
// naming it as name without quoting any of it.
func assertRefusesBinary(t *testing.T, err error, name string) {
	t.Helper()
	if err == nil {
		t.Fatal("the value was accepted")
	}
	for _, want := range []string{"UTF-8", name} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %s", err, want)
		}
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error = %q, want the value kept out of it", err)
	}
}

func TestWritesRefuseAValueThatIsNotUTF8(t *testing.T) {
	const value = "hunter2\xff\xfe"
	for _, tc := range []struct {
		name  string
		run   func(*CLI, ...string) error
		arg   string
		stdin string
	}{
		{"set inline", func(c *CLI, a ...string) error { return c.cmdSet("set", a...) }, "blob=" + value, ""},
		{"set prompt", func(c *CLI, a ...string) error { return c.cmdSet("set", a...) }, "blob", value + "\n" + value + "\n"},
		{"ask", func(c *CLI, a ...string) error { return c.cmdAsk("ask", a...) }, "blob", value + "\n" + value + "\n"},
		{"paste", func(c *CLI, a ...string) error { return c.cmdPaste("paste", a...) }, "blob", value + "\n"},
		{"paste inline", func(c *CLI, a ...string) error { return c.cmdPaste("paste", a...) }, "blob=" + value, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			withStdin(t, tc.stdin)

			c := newTestCLI(t)
			var err error
			stderr := captureStderr(t, func() { err = tc.run(c, "secret/x", "fine=1", tc.arg) })
			assertRefusesBinary(t, err, "blob")
			if strings.Contains(stderr, "hunter2") {
				t.Errorf("stderr = %q, want a refused value kept out of it", stderr)
			}
			if kv := fv.get("secret/x"); kv != nil {
				t.Errorf("secret/x = %v, want nothing written", kv)
			}
		})
	}
}

func TestImportRefusesAValueThatIsNotUTF8(t *testing.T) {
	for name, file := range map[string]string{
		"v1": "{\"secret/a\":{\"k\":\"v\"},\"secret/x\":{\"blob\":\"hunter2\xff\",\"ok\":\"v\"}}",
		"v2": "[{\"export_version\":2,\"data\":{\"secret/a\":{\"versions\":[{\"value\":{\"k\":\"v\"}}]}," +
			"\"secret/x\":{\"versions\":[{\"value\":{\"ok\":\"v\"}},{\"value\":{\"blob\":\"hunter2\xff\"}}]}}}]",
		"v3": "[{\"export_version\":3,\"data\":{\"secret/a\":{\"versions\":[{\"value\":{\"k\":\"v\"}}]}," +
			"\"secret/x\":{\"versions\":[{\"value\":{\"blob\":{\"deep\":[\"hunter2\xff\"]}}}]}}}]",
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			assertRefusesBinary(t, importInput(t, newTestCLI(t), file), "secret/x:blob")
			for _, path := range []string{"secret/a", "secret/x"} {
				if got := fv.versionStates(path); len(got) != 0 {
					t.Errorf("%s versions = %v, want nothing written", path, got)
				}
			}
		})
	}
}

// A name in the file is changed the same way a value is, and the secret would
// land somewhere else.
func TestImportRefusesANameThatIsNotUTF8(t *testing.T) {
	for name, tc := range map[string]struct{ file, want string }{
		"path": {"{\"secret/x\xff\":{\"k\":\"v\"}}", "path"},
		"key":  {"{\"secret/x\":{\"k\xff\":\"v\"}}", "secret/x"},
	} {
		t.Run(name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			err := importInput(t, newTestCLI(t), tc.file)
			assertRefusesBinary(t, err, tc.want)
			if n := len(writesIn(fv.requests())); n != 0 {
				t.Errorf("%d writes, want none", n)
			}
		})
	}
}
