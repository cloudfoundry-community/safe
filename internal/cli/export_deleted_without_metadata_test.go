package cli

// A token may be allowed to read data and only list metadata. A plain export
// leaves out a secret whose newest version is deleted, and the data read says
// that much without the metadata.

import (
	"testing"
)

func TestExportSkipsADeletedSecretWhoseMetadataIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		typed bool
		want  string
	}{
		{"default", false, `{"secret/e/yes":{"k":"v"}}`},
		{"typed", true, `[{"export_version":3,"data":{"secret/e/yes":{"versions":[{"value":{"k":"v"}}]}},"requires_versioning":{}}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			fv := newCLIFakeV2(t)
			fv.setV2("secret/e/deleted", map[string]string{"k": "old"})
			fv.deleteV2("secret/e/deleted", 1)
			fv.setV2("secret/e/destroyed", map[string]string{"k": "old"})
			fv.destroyV2("secret/e/destroyed", 1)
			fv.setV2("secret/e/yes", map[string]string{"k": "v"})
			denyRequests(t, fv, `^GET /v1/secret/metadata/e/(deleted|destroyed|yes)`)

			c := newTestCLI(t)
			c.opt.Export.Typed = tc.typed
			out, err := exportPartial(t, c, "secret/e")
			if err != nil {
				t.Errorf("export: %v", err)
			}
			if out != tc.want+"\n" {
				t.Errorf("stdout = %q, want %q", out, tc.want)
			}
		})
	}
}

// With every version asked for, an older one may still be readable, and only
// the metadata would say so.
func TestExportAllStillFailsWhenADeletedSecretsMetadataIsRefused(t *testing.T) {
	isolateHome(t)
	fv := newCLIFakeV2(t)
	fv.setV2("secret/e/deleted", map[string]string{"k": "alive"}, map[string]string{"k": "gone"})
	fv.deleteV2("secret/e/deleted", 2)
	fv.setV2("secret/e/yes", map[string]string{"k": "v"})
	denyRequests(t, fv, `^GET /v1/secret/metadata/e/deleted`)

	c := newTestCLI(t)
	c.opt.Export.All = true
	_, err := exportPartial(t, c, "secret/e")
	assertUnreadable(t, err, "1")
}
