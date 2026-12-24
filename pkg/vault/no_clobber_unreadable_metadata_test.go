package vault_test

import (
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// A token may be allowed to read data and only list metadata. A data read that
// finds nothing is enough to say there is nothing alive to clobber, just as it
// is when a single secret is copied.
func TestCopyTreeNoClobberWritesOverADeletedSecretWithoutItsMetadata(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/src", map[string]string{"k": "new"})
	fv.setV2("kv2/src/a", map[string]string{"k": "new"})
	fv.setV2("kv2/dst", map[string]string{"k": "old"})
	fv.setV2("kv2/dst/a", map[string]string{"k": "old"})
	fv.deleteV2("kv2/dst", 1)
	fv.deleteV2("kv2/dst/a", 1)
	fv.forbidMetadata("kv2/dst")
	fv.forbidMetadata("kv2/dst/a")

	if err := v.MoveCopyTree("kv2/src", "kv2/dst", false, vault.MoveCopyOpts{SkipIfExists: true, Quiet: true}); err != nil {
		t.Fatalf("MoveCopyTree: %v", err)
	}
	for _, path := range []string{"kv2/dst", "kv2/dst/a"} {
		s, err := v.Read(path)
		if err != nil {
			t.Errorf("Read %s: %v", path, err)
			continue
		}
		if got := s.Get("k"); got != "new" {
			t.Errorf("%s k = %q, want %q", path, got, "new")
		}
	}
}

// What is alive there, or cannot be read either way, still stops the copy. So
// does a deleted secret under a deep copy, which would wipe it.
func TestCopyTreeNoClobberStillRefusesWithoutTheMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*fakeVault)
		opts  vault.MoveCopyOpts
	}{
		"alive": {setup: func(*fakeVault) {}},
		"data refused too": {setup: func(fv *fakeVault) {
			fv.deleteV2("kv2/dst/a", 1)
			fv.forbidData("kv2/dst/a")
		}},
		"deep onto deleted": {
			setup: func(fv *fakeVault) { fv.deleteV2("kv2/dst/a", 1) },
			opts:  vault.MoveCopyOpts{Deep: true, DeletedVersions: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/src/a", map[string]string{"k": "new"})
			fv.setV2("kv2/dst/a", map[string]string{"k": "old"})
			tc.setup(fv)
			fv.forbidMetadata("kv2/dst/a")

			opts := tc.opts
			opts.SkipIfExists, opts.Quiet = true, true
			//A deep copy sees the secret in the listing and declines, which is
			// not an error; the others cannot tell and say so.
			err := v.MoveCopyTree("kv2/src", "kv2/dst", false, opts)
			if err == nil && !opts.Deep {
				t.Error("expected an error, got nil")
			}
			if got := fv.v2States("kv2/dst/a"); len(got) != 1 {
				t.Errorf("destination versions = %v, want the one it had", got)
			}
		})
	}
}
