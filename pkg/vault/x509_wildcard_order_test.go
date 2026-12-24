package vault

// A certificate is good for a name when any one of its DNS names covers it, so
// a wildcard that does not reach the name says nothing about the names after
// it.

import "testing"

func TestValidForDomainLooksPastAWildcardThatDoesNotMatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		sans   []string
		domain string
		want   bool
	}{
		{"single label after a wildcard", []string{"*.example.com", "localhost"}, "localhost", true},
		{"single label before a wildcard", []string{"localhost", "*.example.com"}, "localhost", true},
		{"wildcard after a deeper wildcard", []string{"*.*.example.com", "*.org"}, "example.org", true},
		{"single label nothing covers", []string{"*.example.com", "localhost"}, "remotehost", false},
		{"empty name", []string{"*.example.com", "localhost"}, "", false},
		{"nothing but wildcards", []string{"*.*"}, "a.b", false},
		{"exact name in another case", []string{"Foo.example.com"}, "foo.EXAMPLE.com", true},
		{"wildcard in another case", []string{"*.Example.com"}, "foo.eXample.com", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cert := makeX509WithSANs(nil, tc.sans, nil)
			if got := cert.ValidForDomain(tc.domain); got != tc.want {
				t.Errorf("a certificate for %q valid for %q = %v, want %v", tc.sans, tc.domain, got, tc.want)
			}
		})
	}
}
