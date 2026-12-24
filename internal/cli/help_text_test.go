package cli

// Help that names an option safe does not have, or describes output it does
// not print, sends people to try it. These hold the text to the code.

import (
	"strings"
	"testing"
)

func TestHelpMatchesWhatTheCommandsDo(t *testing.T) {
	for _, tc := range []struct {
		topic        string
		says, denies []string
	}{
		{"tree", []string{"--exact", "default"}, []string{"<secret-name>:", "inline"}},
		{"paths", []string{"--exact", "default"}, []string{"If '-q' is given"}},
		{"auth", []string{"--json"}, []string{"-j,"}},
		{"prompt", []string{"USAGE: safe prompt"}, []string{"safe echo"}},
		{"x509 crl", []string{"safe x509 issue --ca"}, []string{"safe issue"}},
		{"copy", []string{"deleted"}, []string{"living"}},
		{"x509 validate", []string{"alternate names"}, []string{"against the CN"}},
		{"x509 issue", []string{"ed25519", "signing key"}, []string{"md5-rsa", " dsa-sha1", " dsa-sha256", "Defaults to sha512-rsa."}},
		{"x509 reissue", []string{"signing key"}, []string{"md5-rsa", " dsa-sha256", "Defaults to sha512-rsa."}},
		{"x509 renew", []string{"signing key"}, []string{"md5-rsa", " dsa-sha256", "Defaults to sha512-rsa."}},
	} {
		text := helpText(t, tc.topic)
		for _, want := range tc.says {
			if !strings.Contains(text, want) {
				t.Errorf("safe help %s does not say %q:\n%s", tc.topic, want, text)
			}
		}
		for _, wrong := range tc.denies {
			if strings.Contains(text, wrong) {
				t.Errorf("safe help %s still says %q:\n%s", tc.topic, wrong, text)
			}
		}
	}
}
