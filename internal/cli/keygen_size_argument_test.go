package cli

// gen, ssh, rsa, and dhparam take a size ahead of their paths, and a number
// too big to be one used to be taken for a path instead. The size was
// dropped, a secret was written at a path named after it, and what the paths
// that followed held was replaced with something of the default size.

import (
	"strings"
	"testing"
)

func TestKeygenRefusesASizeThatDoesNotFit(t *testing.T) {
	for _, tc := range []struct {
		command string
		run     func(c *CLI, args ...string) error
		args    []string
	}{
		{"gen", func(c *CLI, a ...string) error { return c.cmdGen("gen", a...) }, []string{"secret/x", "password"}},
		{"ssh", func(c *CLI, a ...string) error { return c.cmdSsh("ssh", a...) }, []string{"secret/x"}},
		{"rsa", func(c *CLI, a ...string) error { return c.cmdRsa("rsa", a...) }, []string{"secret/x"}},
		{"dhparam", func(c *CLI, a ...string) error { return c.cmdDhparam("dhparam", a...) }, []string{"secret/x"}},
	} {
		for _, size := range []string{"65536", "99999999999999999999999"} {
			t.Run(tc.command+" "+size, func(t *testing.T) {
				isolateHome(t)
				fv := newCLIFake(t)
				fv.set("secret/x", map[string]string{"private": "precious", "password": "precious"})

				err := tc.run(newKeygenCLI(t), append([]string{size}, tc.args...)...)
				if err == nil || !strings.Contains(err.Error(), size) || !strings.Contains(err.Error(), "size") {
					t.Errorf("%s %s = %v, want an error naming it as a bad size", tc.command, size, err)
				}
				for _, r := range fv.requests() {
					if strings.HasPrefix(r, "PUT ") || strings.HasPrefix(r, "POST ") {
						t.Errorf("wrote %q over a size that was refused", r)
					}
				}
				if got := fv.get("secret/x")["private"]; got != "precious" {
					t.Error("what secret/x held was replaced")
				}
			})
		}
	}
}

// A length given with --length leaves every argument a path or a key, so a
// first argument of digits is one too.
func TestGenWithALengthOptionTakesDigitsAsAPath(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	c := newKeygenCLI(t)
	c.opt.Gen.Length = 12
	c.opt.Gen.Policy = "a-z"
	if err := c.cmdGen("gen", "secret/99999", "password"); err != nil {
		t.Fatalf("gen --length 12 secret/99999 password: %v", err)
	}
	if got := len(fv.get("secret/99999")["password"]); got != 12 {
		t.Errorf("the password has %d characters, want 12", got)
	}
}
