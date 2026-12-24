package vault_test

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

func deletedVersionsOpts(skipped *atomic.Uint64) vault.TreeOpts {
	return vault.TreeOpts{
		FetchKeys:           true,
		FetchAllVersions:    true,
		GetDeletedVersions:  true,
		AllowDeletedSecrets: true,
		SkippedForbidden:    skipped,
	}
}

// Reading a deleted version means undeleting it for a moment. When the read
// does not work out, the version still has to be deleted again.
func TestWalkDeletesAVersionAgainWhenItCannotReadIt(t *testing.T) {
	v, fv := newTestVault(t)
	fv.mountV2("kv2")
	fv.setV2("kv2/t/a", map[string]string{"k": "1"})
	fv.deleteV2("kv2/t/a", 1)
	fv.forbidData("kv2/t/a")

	var skipped atomic.Uint64
	if _, err := v.ConstructSecrets("kv2/t", deletedVersionsOpts(&skipped)); err != nil {
		t.Fatalf("ConstructSecrets: %v", err)
	}
	if n := fv.requestCount(`/kv2/undelete/t/a`); n != 1 {
		t.Fatalf("%d undeletes sent, want 1: this test needs the walk to try", n)
	}
	if got := fv.v2States("kv2/t/a"); !slices.Equal(got, []string{"deleted"}) {
		t.Errorf("versions = %v, want [deleted]", got)
	}
	if n := skipped.Load(); n != 1 {
		t.Errorf("%d skipped reads counted, want 1", n)
	}
}

// If the version cannot be deleted again, whoever ran the walk has to hear that
// it is now readable, whether or not the read itself worked.
func TestWalkReportsAVersionItCouldNotDeleteAgain(t *testing.T) {
	for name, readable := range map[string]bool{"readable": true, "unreadable": false} {
		t.Run(name, func(t *testing.T) {
			v, fv := newTestVault(t)
			fv.mountV2("kv2")
			fv.setV2("kv2/t/a", map[string]string{"k": "1"})
			fv.deleteV2("kv2/t/a", 1)
			fv.refuseVersionDeletes("kv2/t/a")
			if !readable {
				fv.forbidData("kv2/t/a")
			}

			_, err := v.ConstructSecrets("kv2/t", deletedVersionsOpts(nil))
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), "kv2/t/a") || !strings.Contains(err.Error(), "deleted again") {
				t.Errorf("the error does not say the version was left undeleted: %v", err)
			}
		})
	}
}
