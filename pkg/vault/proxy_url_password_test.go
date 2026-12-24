package vault

// The proxy URL has no place for a password, which does not stop anybody from
// putting one there, and the error about a URL that does not parse ends up in
// the log of whatever ran safe.

import (
	"strings"
	"testing"
)

func TestSOCKS5URLErrorsDoNotRepeatTheURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		url  string
	}{
		{"a percent sign that escapes nothing", "ssh+socks5://me:hunter2%zz@bastion/key"},
		{"a slash in the password", "ssh+socks5://me:hunter2/more@bastion/key"},
		{"a control character", "ssh+socks5://me:hunter2\x7f@bastion/key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := openHelper(t, tc.url)
			if err == nil {
				t.Fatal("the URL was accepted")
			}
			if !strings.Contains(err.Error(), "could not parse proxy URL") {
				t.Errorf("error = %q, want it to say that the URL could not be parsed", err)
			}
			for _, secret := range []string{"hunter2", "%zz"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error = %q, which repeats part of the password", err)
				}
			}
		})
	}
}
