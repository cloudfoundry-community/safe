package cli

// What get, export, and curl print is data. It has to arrive as Vault holds
// it, and a write of it that fails has to fail the command.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const colored = "\x1b[01;31mred\x1b[00m"

func TestGetPrintsColorCodesHeldInTheValue(t *testing.T) {
	isolateHome(t)
	newCLIFake(t).set("secret/a", map[string]string{"k": colored})

	out := captureStdout(t, func() {
		if err := newTestCLI(t).cmdGet("get", "secret/a:k"); err != nil {
			t.Fatalf("cmdGet: %v", err)
		}
	})
	if out != colored+"\n" {
		t.Errorf("get = %q, want %q", out, colored+"\n")
	}
}

func TestCurlPrintsColorCodesHeldInTheBody(t *testing.T) {
	for _, dataOnly := range []bool{true, false} {
		isolateHome(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(colored))
		}))
		t.Setenv("VAULT_ADDR", srv.URL)
		t.Setenv("VAULT_TOKEN", "test-token")

		c := newTestCLI(t)
		c.opt.Curl.DataOnly = dataOnly
		out := captureStdout(t, func() {
			if err := c.cmdCurl("curl", "/sys/thing"); err != nil {
				t.Errorf("cmdCurl: %v", err)
			}
		})
		srv.Close()
		if !strings.HasSuffix(out, colored+"\n") {
			t.Errorf("curl (data only: %v) = %q, want it to end in %q", dataOnly, out, colored+"\n")
		}
	}
}

// brokenStdout makes every write to standard output fail for the test.
func brokenStdout(t *testing.T) {
	t.Helper()
	f, err := os.Open(os.DevNull) // opened for reading, so writes are refused
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = f
	t.Cleanup(func() {
		os.Stdout = orig
		_ = f.Close()
	})
}

func TestAFailedWriteToStdoutFailsTheCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(c *CLI) error
	}{
		{"export", func(c *CLI) error { return c.cmdExport("export", "secret/a") }},
		{"get a secret", func(c *CLI) error { return c.cmdGet("get", "secret/a") }},
		{"get a key", func(c *CLI) error { return c.cmdGet("get", "secret/a:k") }},
		{"get several", func(c *CLI) error { return c.cmdGet("get", "secret/a", "secret/b") }},
		{"get keys", func(c *CLI) error {
			c.opt.Get.KeysOnly = true
			return c.cmdGet("get", "secret/a")
		}},
		{"get keys of several", func(c *CLI) error {
			c.opt.Get.KeysOnly = true
			return c.cmdGet("get", "secret/a", "secret/b")
		}},
		{"curl", func(c *CLI) error { return c.cmdCurl("curl", "/secret/a") }},
		{"curl data", func(c *CLI) error {
			c.opt.Curl.DataOnly = true
			return c.cmdCurl("curl", "/secret/a")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			fv.set("secret/a", map[string]string{"k": "v"})
			fv.set("secret/b", map[string]string{"k": "v"})
			brokenStdout(t)

			err := tc.run(newTestCLI(t))
			if err == nil {
				t.Fatal("the output was lost and the command reported success")
			}
			if !strings.Contains(err.Error(), "standard output") {
				t.Errorf("error = %q, want it to name standard output", err)
			}
		})
	}
}
