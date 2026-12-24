package cli

// An export that could not read everything it found used to print what it had
// and exit 0, so a backup with holes in it looked like a whole one. What it
// prints is unchanged, and it now fails and says how much is missing.

import (
	"strings"
	"testing"
)

// exportPartial runs export and returns what it printed along with its error.
func exportPartial(t *testing.T, c *CLI, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = c.cmdExport("export", args...) })
	return out, err
}

// assertUnreadable fails unless err counts n things the export could not read
// and calls it a refusal in the words a caller scanning stderr looks for.
func assertUnreadable(t *testing.T, err error, n string) {
	t.Helper()
	if err == nil {
		t.Fatal("export left out what it could not read and reported success")
	}
	for _, want := range []string{n + " secret", "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to contain %q", err, want)
		}
	}
}

func TestExportFailsWhenAKVv1ReadIsRefused(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	fv.set("secret/e/no", map[string]string{"k": "hidden"})
	fv.set("secret/e/no2", map[string]string{"k": "hidden"})
	fv.set("secret/e/yes", map[string]string{"k": "v"})
	fv.denyGet("secret/e/no")
	fv.denyGet("secret/e/no2")

	out, err := exportPartial(t, newTestCLI(t), "secret/e")
	assertUnreadable(t, err, "2")
	want := `{"secret/e/no":{},"secret/e/no2":{},"secret/e/yes":{"k":"v"}}` + "\n"
	if out != want {
		t.Errorf("stdout = %q, want it unchanged: %q", out, want)
	}
}

func TestExportFailsWhenAKVv2DataReadIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		all  bool
		want string
	}{
		{"latest only", false, `{"secret/e/no":{},"secret/e/yes":{"k":"v"}}`},
		{"all versions", true, `{"secret/e/no":{},"secret/e/yes":{"k":"v"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/e/no", map[string]string{"k": "hidden"})
			fv.setV2("secret/e/yes", map[string]string{"k": "v"})
			denyRequests(t, fv, `^GET /v1/secret/data/e/no`)

			c := newTestCLI(t)
			c.opt.Export.All = tc.all
			out, err := exportPartial(t, c, "secret/e")
			assertUnreadable(t, err, "1")
			if out != tc.want+"\n" {
				t.Errorf("stdout = %q, want it unchanged: %q", out, tc.want)
			}
		})
	}
}

// With no metadata there are no versions to report, and the export indexed the
// first of them anyway.
func TestExportSurvivesARefusedMetadataRead(t *testing.T) {
	for _, tc := range []struct {
		name       string
		all, typed bool
		yes        []map[string]string
		want       string
	}{
		{
			name: "v1 file",
			yes:  []map[string]string{{"k": "v"}},
			want: `{"secret/e/yes":{"k":"v"}}`,
		},
		{
			name: "v2 file",
			all:  true,
			yes:  []map[string]string{{"k": "u"}, {"k": "v"}},
			want: `[{"export_version":2,"data":{"secret/e/yes":{"versions":[{"value":{"k":"u"}},{"value":{"k":"v"}}]}},"requires_versioning":{"secret":true}}]`,
		},
		{
			name:  "v3 file",
			typed: true,
			yes:   []map[string]string{{"k": "v"}},
			want:  `[{"export_version":3,"data":{"secret/e/yes":{"versions":[{"value":{"k":"v"}}]}},"requires_versioning":{}}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/e/no", map[string]string{"k": "hidden"})
			fv.setV2("secret/e/yes", tc.yes...)
			denyRequests(t, fv, `^GET /v1/secret/metadata/e/no`)

			c := newTestCLI(t)
			c.opt.Export.Deleted = true
			c.opt.Export.All = tc.all
			c.opt.Export.Typed = tc.typed
			out, err := exportPartial(t, c, "secret/e")
			assertUnreadable(t, err, "1")
			if out != tc.want+"\n" {
				t.Errorf("stdout = %q, want %q", out, tc.want)
			}
		})
	}
}
