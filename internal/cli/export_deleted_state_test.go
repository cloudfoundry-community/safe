package cli

// The version 1 file has nowhere to record that a version is deleted or
// destroyed. export -d used to write one anyway when no secret had a history,
// and importing it brought deleted secrets back to life.

import (
	"testing"
)

func TestExportDeletedRecordsTheStateOfALoneVersion(t *testing.T) {
	for _, all := range []bool{false, true} {
		isolateHome(t)
		fv := newCLIFakeV2(t)
		fv.setV2("secret/x/deleted", map[string]string{"k": "1"})
		fv.setV2("secret/x/destroyed", map[string]string{"k": "2"})
		fv.setV2("secret/x/live", map[string]string{"k": "3"})
		fv.deleteV2("secret/x/deleted", 1)
		fv.destroyV2("secret/x/destroyed", 1)

		c := newTestCLI(t)
		c.opt.Export.Deleted = true
		c.opt.Export.All = all
		out := exportOutput(t, c, "secret/x")
		want := `[{"export_version":2,"data":{` +
			`"secret/x/deleted":{"versions":[{"deleted":true,"value":{"k":"1"}}]},` +
			`"secret/x/destroyed":{"versions":[{"destroyed":true}]},` +
			`"secret/x/live":{"versions":[{"value":{"k":"3"}}]}},"requires_versioning":{}}]` + "\n"
		if out != want {
			t.Errorf("export -d (all: %v) =\n%s\nwant:\n%s", all, out, want)
		}

		dst := newCLIFakeV2(t)
		if err := importInput(t, newTestCLI(t), out); err != nil {
			t.Fatalf("cmdImport: %v", err)
		}
		for path, state := range map[string]string{
			"secret/x/deleted": "deleted", "secret/x/destroyed": "destroyed", "secret/x/live": "alive",
		} {
			if got := dst.versionStates(path); !equalStrings(got, []string{state}) {
				t.Errorf("imported %s = %v, want one %s version", path, got, state)
			}
		}
	}
}

// With nothing deleted, -d changes nothing about the file.
func TestExportDeletedOfLiveSecretsIsStillTheV1File(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/x/live", map[string]string{"k": "3"})

	c := newTestCLI(t)
	c.opt.Export.Deleted = true
	if out, want := exportOutput(t, c, "secret/x"), `{"secret/x/live":{"k":"3"}}`+"\n"; out != want {
		t.Errorf("export -d = %q, want %q", out, want)
	}
}
