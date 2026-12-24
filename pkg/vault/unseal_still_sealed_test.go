package vault_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// newSealedVault returns a sealed Vault that takes threshold keys, and a count
// of the waits Unseal asked for between polls, none of which are served.
func newSealedVault(t *testing.T, threshold int) (*vault.Vault, *fakeVault, *int) {
	t.Helper()
	v, fv := newTestVault(t)
	fv.sealed = true
	fv.threshold = threshold
	fv.shares = 5
	waits := new(int)
	t.Cleanup(vault.SetSealSleepForTest(v, func(context.Context, time.Duration) error {
		*waits++
		return nil
	}))
	return v, fv, waits
}

// Vault takes a repeated key without complaint and makes no progress on it, so
// submitting every key is no proof that the Vault opened.
func TestUnsealFailsWhenTheVaultIsStillSealed(t *testing.T) {
	v, fv, waits := newSealedVault(t, 3)

	err := v.Unseal([]string{"k1", "k2"})
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "still sealed") {
		t.Errorf("the error does not say the Vault is still sealed: %v", err)
	}
	for _, key := range []string{"k1", "k2"} {
		if strings.Contains(err.Error(), key) {
			t.Error("the error contains an unseal key")
		}
	}
	if *waits == 0 {
		t.Error("gave up without polling")
	}
	if n := fv.requestCount(`^GET /v1/sys/seal-status`); n > 20 {
		t.Errorf("%d status requests, want a short poll", n)
	}
}

// A node joining a Raft cluster can report itself sealed for a moment after it
// has taken the last key.
func TestUnsealWaitsForANodeThatLags(t *testing.T) {
	v, fv, waits := newSealedVault(t, 4)
	fv.afterRequest(`^GET /v1/sys/seal-status`, 3, func() {
		fv.mu.Lock()
		defer fv.mu.Unlock()
		fv.sealed = false
	})

	if err := v.Unseal([]string{"k1", "k2", "k3"}); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if n := fv.requestCount(`^GET /v1/sys/seal-status`); n != 4 {
		t.Errorf("%d status requests, want it to stop at the 4th, the first to say unsealed", n)
	}
	if *waits != 3 {
		t.Errorf("%d waits, want 3", *waits)
	}
}

// More keys than the threshold is fine, and so is a Vault that was open all
// along. Neither has anything to wait for.
func TestUnsealAcceptsMoreKeysThanNeeded(t *testing.T) {
	for name, tc := range map[string]struct {
		threshold, submitted int
		sealed               bool
	}{
		"three keys for a threshold of one": {threshold: 1, submitted: 1, sealed: true},
		"three keys for a threshold of two": {threshold: 2, submitted: 2, sealed: true},
		"already unsealed":                  {threshold: 3, submitted: 1, sealed: false},
	} {
		t.Run(name, func(t *testing.T) {
			v, fv, waits := newSealedVault(t, tc.threshold)
			fv.sealed = tc.sealed

			if err := v.Unseal([]string{"k1", "k2", "k3"}); err != nil {
				t.Fatalf("Unseal: %v", err)
			}
			//One more than the keys, for the reset that comes first.
			if n := fv.requestCount(`^PUT /v1/sys/unseal`); n != tc.submitted+1 {
				t.Errorf("%d keys submitted, want %d", n-1, tc.submitted)
			}
			if *waits != 0 {
				t.Errorf("%d waits, want none", *waits)
			}
		})
	}
}
