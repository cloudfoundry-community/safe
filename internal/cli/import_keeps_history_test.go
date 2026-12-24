package cli

// A versioned file used to replace the whole history of every secret in it,
// including the ones it holds a single version of. One deleted secret is enough
// to make export -d write such a file, so bringing it back in cost every live
// secret beside it the versions it already had.

import (
	"strings"
	"testing"
)

// v2File is a version 2 export of secret/d with the given entry.
func v2File(entry string) string {
	return `[{"export_version":2,"data":{"secret/d":` + entry + `},"requires_versioning":{}}]`
}

func TestExportDeletedLeavesTheNumberOfALoneLiveVersionOut(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	one, two := map[string]string{"k": "1"}, map[string]string{"k": "2"}
	fv.setV2("secret/x/deleted", one, two)
	fv.deleteV2("secret/x/deleted", 2)
	fv.setV2("secret/x/live", one, two)

	c := newTestCLI(t)
	c.opt.Export.Deleted = true
	want := `[{"export_version":2,"data":{` +
		`"secret/x/deleted":{"first":2,"versions":[{"deleted":true,"value":{"k":"2"}}]},` +
		`"secret/x/live":{"versions":[{"value":{"k":"2"}}]}},"requires_versioning":{}}]` + "\n"
	if out := exportOutput(t, c, "secret/x"); out != want {
		t.Errorf("export -d =\n%s\nwant:\n%s", out, want)
	}
}

func TestImportOfExportDeletedKeepsTheHistoryThatIsThere(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	one, two, three := map[string]string{"k": "1"}, map[string]string{"k": "2"}, map[string]string{"k": "3"}
	fv.setV2("secret/x/deleted", one, two, three)
	fv.deleteV2("secret/x/deleted", 3)
	fv.setV2("secret/x/live", one, two, three)

	c := newTestCLI(t)
	c.opt.Export.Deleted = true
	file := exportOutput(t, c, "secret/x")
	if err := importInput(t, newTestCLI(t), file); err != nil {
		t.Fatalf("cmdImport: %v", err)
	}

	if got, want := fv.versionStates("secret/x/live"), []string{"alive", "alive", "alive", "alive"}; !equalStrings(got, want) {
		t.Errorf("live versions = %v, want %v", got, want)
	}
	if got, want := fv.versionStates("secret/x/deleted"), []string{"alive", "alive", "deleted", "deleted"}; !equalStrings(got, want) {
		t.Errorf("deleted versions = %v, want %v", got, want)
	}
	assertRawJSON(t, "version 1", fv.versionRaw("secret/x/live", 1), map[string]string{"k": `"1"`})
	assertRawJSON(t, "version 4", fv.versionRaw("secret/x/live", 4), map[string]string{"k": `"3"`})
	assertRawJSON(t, "deleted version 4", fv.versionRaw("secret/x/deleted", 4), map[string]string{"k": `"3"`})
}

func TestImportOfOneVersionIsAddedToWhatIsThere(t *testing.T) {
	for _, tc := range []struct {
		name, entry, state string
		denyMetadata       bool
	}{
		{name: "live", entry: `{"versions":[{"value":{"k":"new"}}]}`, state: "alive"},
		{name: "live and numbered", entry: `{"first":3,"versions":[{"value":{"k":"new"}}]}`, state: "alive"},
		{name: "deleted", entry: `{"versions":[{"deleted":true,"value":{"k":"new"}}]}`, state: "deleted"},
		{name: "deleted and numbered", entry: `{"first":3,"versions":[{"deleted":true,"value":{"k":"new"}}]}`, state: "deleted"},
		{name: "destroyed", entry: `{"versions":[{"destroyed":true}]}`, state: "destroyed"},
		{name: "metadata refused", entry: `{"first":3,"versions":[{"value":{"k":"new"}}]}`, state: "alive", denyMetadata: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/d", map[string]string{"k": "1"}, map[string]string{"k": "2"})
			if tc.denyMetadata {
				fv.denyMetadataGet("secret/d")
			}

			if err := importInput(t, newTestCLI(t), v2File(tc.entry)); err != nil {
				t.Fatalf("cmdImport: %v", err)
			}
			if got, want := fv.versionStates("secret/d"), []string{"alive", "alive", tc.state}; !equalStrings(got, want) {
				t.Fatalf("versions = %v, want %v", got, want)
			}
			assertRawJSON(t, "version 2", fv.versionRaw("secret/d", 2), map[string]string{"k": `"2"`})
			if tc.state != "destroyed" {
				assertRawJSON(t, "version 3", fv.versionRaw("secret/d", 3), map[string]string{"k": `"new"`})
			}
		})
	}
}

// Where there is nothing to keep, a lone version still gets the number it had.
func TestImportOfOneVersionKeepsItsNumberWhereNothingIsThere(t *testing.T) {
	for _, state := range []string{"alive", "deleted"} {
		t.Run(state, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			entry := `{"first":3,"versions":[{"deleted":` + map[string]string{"alive": "false", "deleted": "true"}[state] + `,"value":{"k":"new"}}]}`
			if err := importInput(t, newTestCLI(t), v2File(entry)); err != nil {
				t.Fatalf("cmdImport: %v", err)
			}
			if got, want := fv.versionStates("secret/d"), []string{"destroyed", "destroyed", state}; !equalStrings(got, want) {
				t.Errorf("versions = %v, want %v", got, want)
			}
		})
	}
}

// A history in the file, or --shallow, still replaces what is there.
func TestImportOfAHistoryStillReplacesWhatIsThere(t *testing.T) {
	for _, tc := range []struct {
		name, entry      string
		shallow, ignored bool
		want             []string
	}{
		{name: "history", entry: `{"versions":[{"value":{"k":"a"}},{"value":{"k":"b"}}]}`, want: []string{"alive", "alive"}},
		{name: "history with its start ignored", entry: `{"versions":[{"destroyed":true},{"value":{"k":"b"}}]}`, ignored: true, want: []string{"alive"}},
		{name: "shallow", entry: `{"versions":[{"value":{"k":"b"}}]}`, shallow: true, want: []string{"alive"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/d", map[string]string{"k": "1"}, map[string]string{"k": "2"}, map[string]string{"k": "3"})

			c := newTestCLI(t)
			c.opt.Import.Shallow = tc.shallow
			c.opt.Import.IgnoreDestroyed = tc.ignored
			if err := importInput(t, c, v2File(tc.entry)); err != nil {
				t.Fatalf("cmdImport: %v", err)
			}
			if got := fv.versionStates("secret/d"); !equalStrings(got, tc.want) {
				t.Errorf("versions = %v, want %v", got, tc.want)
			}
		})
	}
}

// KV version 1 has no numbers to keep, so a lone live value fits it whatever
// number it had. A deleted one has nowhere to go.
func TestImportOfOneNumberedVersionOntoKVv1(t *testing.T) {
	isolateHome(t)
	fv := newCLIFake(t)
	if err := importInput(t, newTestCLI(t), v2File(`{"first":3,"versions":[{"value":{"k":"new"}}]}`)); err != nil {
		t.Fatalf("cmdImport: %v", err)
	}
	if got := fv.get("secret/d")["k"]; got != "new" {
		t.Errorf("k = %q, want %q", got, "new")
	}

	err := importInput(t, newTestCLI(t), v2File(`{"first":3,"versions":[{"deleted":true,"value":{"k":"gone"}}]}`))
	if err == nil || !strings.Contains(err.Error(), "KV version 1") {
		t.Errorf("importing a deleted version onto KV v1 = %v, want a refusal", err)
	}
	if got := fv.get("secret/d")["k"]; got != "new" {
		t.Errorf("k = %q after the refusal, want it left as %q", got, "new")
	}
}
