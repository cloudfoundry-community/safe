package yamlenc

import "testing"

// A key can be plain or quoted, but not a literal block, and one that ends
// in << reads as a merge. Vault puts no such limits on the names of keys.
func TestMarshalQuotesKeysThatDoNotReadBack(t *testing.T) {
	for _, tc := range []struct{ key, want string }{
		{"a\nb", "\"a\\nb\": v\n"},
		{"a\n", "\"a\\n\": v\n"},
		{"a\n\n  b", "\"a\\n\\n  b\": v\n"},
		{"<<", "\"<<\": v\n"},
		{"a<<", "\"a<<\": v\n"},
		{"1:30.5", "\"1:30.5\": v\n"},
		// These read back as they are, and stay plain.
		{"<<a", "<<a: v\n"},
		{"a<<b", "a<<b: v\n"},
	} {
		out, err := Marshal(map[string]string{tc.key: "v"})
		if err != nil {
			t.Fatalf("Marshal(%q): %v", tc.key, err)
		}
		if string(out) != tc.want {
			t.Errorf("key %q was written as %q, want %q", tc.key, out, tc.want)
		}
		var back map[string]string
		if err := Unmarshal(out, &back); err != nil {
			t.Errorf("key %q does not parse back: %s", tc.key, ErrorMessage(err))
		} else if len(back) != 1 || back[tc.key] != "v" {
			t.Errorf("key %q read back as %q", tc.key, back)
		}
	}
}

// Nested maps are how safe get prints secrets, with the key at a deeper
// indent than the path above it.
func TestMarshalQuotesRiskyKeysInNestedMaps(t *testing.T) {
	out, err := Marshal(map[string]map[string]string{
		"secret/x": {"a\nb": "one\ntwo\n", "<<": "<<"},
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := "secret/x:\n  \"<<\": <<\n  \"a\\nb\": |\n    one\n    two\n"
	if string(out) != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}
