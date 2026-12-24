package cli

// Importing a versioned file wipes the history at the destination before
// writing the one in the file. When the file, or the flags, leave no version
// to write, that wipe used to be all that happened.

import (
	"strings"
	"testing"
)

func TestImportLeavesTheDestinationWhenNoVersionIsLeft(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		versions                string
		ignoreDel, ignoreDes, s bool
	}{
		{name: "every version deleted", versions: `[{"deleted":true,"value":{"k":"x"}}]`, ignoreDel: true},
		{name: "every version destroyed", versions: `[{"destroyed":true}]`, ignoreDes: true},
		{name: "shallow", versions: `[{"deleted":true,"value":{"k":"x"}}]`, ignoreDel: true, s: true},
		{name: "no versions in the file", versions: `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/d", map[string]string{"live": "1"})

			c := newTestCLI(t)
			c.opt.Import.IgnoreDeleted = tc.ignoreDel
			c.opt.Import.IgnoreDestroyed = tc.ignoreDes
			c.opt.Import.Shallow = tc.s
			var err error
			stderr := captureStderr(t, func() {
				err = importInput(t, c, `[{"export_version":2,"data":{"secret/d":{"versions":`+tc.versions+`},"secret/e":{"versions":[{"value":{"k":"v"}}]}},"requires_versioning":{}}]`)
			})
			if err != nil {
				t.Fatalf("cmdImport: %v", err)
			}
			if got := fv.versionStates("secret/d"); !equalStrings(got, []string{"alive"}) {
				t.Errorf("secret/d versions = %v, want the live one left alone", got)
			}
			if got := fv.versionStates("secret/e"); !equalStrings(got, []string{"alive"}) {
				t.Errorf("secret/e versions = %v, want it imported", got)
			}
			if !strings.Contains(stderr, "skipping secret/d") {
				t.Errorf("stderr does not say secret/d was skipped:\n%s", stderr)
			}
			if strings.Contains(stderr, "secret/e") {
				t.Errorf("stderr warns about secret/e, which was written:\n%s", stderr)
			}
		})
	}
}

// Shallow keeps the newest version, and a version the flags leave out is not
// the newest one there is to keep.
func TestShallowImportKeepsTheNewestVersionNotIgnored(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)

	c := newTestCLI(t)
	c.opt.Import.IgnoreDeleted = true
	c.opt.Import.IgnoreDestroyed = true
	c.opt.Import.Shallow = true
	err := importInput(t, c, `[{"export_version":2,"data":{"secret/d":{"versions":[`+
		`{"value":{"k":"1"}},{"value":{"k":"2"}},{"destroyed":true},{"deleted":true,"value":{"k":"4"}}`+
		`]}},"requires_versioning":{"secret":true}}]`)
	if err != nil {
		t.Fatalf("cmdImport: %v", err)
	}
	if got := fv.versionStates("secret/d"); !equalStrings(got, []string{"alive"}) {
		t.Fatalf("secret/d versions = %v, want one live version", got)
	}
	assertRawJSON(t, "secret/d", fv.versionRaw("secret/d", 1), map[string]string{"k": `"2"`})
}
