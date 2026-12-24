package cli

// The names given with --name are all the names the certificate is to have,
// and a URI left over from before is an identity nobody asked for.

import (
	"crypto/x509"
	"net/url"
	"slices"
	"testing"
)

func TestNameReplacesURINames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		uris  int
		run   func(c *CLI, names []string) error
	}{
		{"renew", []string{"new.example.com"}, 0, func(c *CLI, names []string) error {
			c.opt.X509.Renew.Name = names
			return c.cmdX509Renew("x509 renew", "secret/a")
		}},
		{"reissue", []string{"new.example.com"}, 0, func(c *CLI, names []string) error {
			c.opt.X509.Reissue.Name = names
			return c.cmdX509Reissue("x509 reissue", "secret/a")
		}},
		{"renew without --name", nil, 1, func(c *CLI, _ []string) error {
			return c.cmdX509Renew("x509 renew", "secret/a")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFake(t)
			template := &x509.Certificate{
				DNSNames: []string{"old.example.com"},
				URIs:     []*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/old"}},
			}
			template.Subject.CommonName = "a"
			fv.set("secret/a", importedCert(t, template))

			var err error
			captureStdout(t, func() { err = tc.run(newX509CLI(t), tc.names) })
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			got, err := readStoredX509(t, fv, "secret/a")
			if err != nil {
				t.Fatalf("read the result: %v", err)
			}
			if len(got.Certificate.URIs) != tc.uris {
				t.Errorf("URI names = %v, want %d", got.Certificate.URIs, tc.uris)
			}
			if tc.names != nil && !slices.Equal(got.Certificate.DNSNames, tc.names) {
				t.Errorf("DNS names = %v, want %v", got.Certificate.DNSNames, tc.names)
			}
		})
	}
}
