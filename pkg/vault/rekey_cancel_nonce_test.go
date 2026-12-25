package vault

// A server refuses to cancel a rekey for a request that does not name it, and
// one that somebody else started is not ours to cancel.
//
// captureStderr swaps os.Stderr, so nothing here may run in parallel.

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
)

func TestReKeyClearsALeftOverRekeyFirst(t *testing.T) {
	v, srv := newRekeyServer(t)
	srv.open("left-over")
	prompt.SetReader(strings.NewReader("old-key\n"))
	t.Cleanup(func() { prompt.SetReader(nil) })

	keys, err := v.ReKey(1, 1, nil)
	if err != nil {
		t.Fatalf("ReKey: %v", err)
	}
	if !slices.Equal(keys, []string{"new-key"}) {
		t.Errorf("got keys %q, want new-key", keys)
	}
	if _, canceled := srv.state(); !slices.Equal(canceled, []string{"left-over"}) {
		t.Errorf("the server canceled %q, want only left-over", canceled)
	}
}

func TestReKeySendsNoCancelWhenNothingIsOpen(t *testing.T) {
	v, srv := newRekeyServer(t)
	prompt.SetReader(strings.NewReader("old-key\n"))
	t.Cleanup(func() { prompt.SetReader(nil) })

	if _, err := v.ReKey(1, 1, nil); err != nil {
		t.Fatalf("ReKey: %v", err)
	}
	if _, canceled := srv.state(); len(canceled) != 0 {
		t.Errorf("the server canceled %q, want nothing canceled", canceled)
	}
}

// While the operator is being asked for keys, somebody else can cancel the
// rekey and start another one.
func TestReKeyCancelsOnlyItsOwnRekey(t *testing.T) {
	for name, tc := range map[string]struct {
		open string // the rekey that has taken the place of ours
		says string
	}{
		"another is open": {open: "theirs", says: "somebody else"},
		"none is open":    {open: "", says: "no longer open"},
	} {
		t.Run(name, func(t *testing.T) {
			v, srv := newRekeyServer(t)
			prompt.SetReader(interruptingReader{func() { srv.open(tc.open) }})
			t.Cleanup(func() { prompt.SetReader(nil) })

			var err error
			stderr := captureStderr(t, func() { _, err = v.ReKey(1, 1, nil) })
			if !errors.Is(err, io.EOF) {
				t.Fatalf("ReKey returned %v, want it to wrap io.EOF", err)
			}
			if open, canceled := srv.state(); open != tc.open || len(canceled) != 0 {
				t.Errorf("the server canceled %q and has %q open, want nothing canceled and %q open", canceled, open, tc.open)
			}
			if !strings.Contains(stderr, tc.says) {
				t.Errorf("stderr does not say %q:\n%s", tc.says, stderr)
			}
			if strings.Contains(stderr, "canceled successfully") {
				t.Errorf("safe claims a cancel that never happened:\n%s", stderr)
			}
		})
	}
}

// A signal can come in after the server has been asked to start a rekey and
// before it has said which one it started.
func TestReKeyInterruptedDuringTheStartCancelsIt(t *testing.T) {
	v, srv := newRekeyServer(t)
	starting, answer := make(chan struct{}), make(chan struct{})
	srv.onStart = func() {
		close(starting)
		<-answer
	}
	prompt.SetReader(strings.NewReader(""))
	t.Cleanup(func() { prompt.SetReader(nil) })

	var interrupt func() time.Duration
	offered := make(chan struct{})
	failed := make(chan error, 1)
	go func() {
		_, err := v.ReKeyWithInterrupt(1, 1, nil, func(fn func() time.Duration) {
			interrupt = fn
			close(offered)
		})
		failed <- err
	}()
	<-offered
	<-starting
	canceled := make(chan struct{})
	go func() {
		interrupt()
		close(canceled)
	}()
	close(answer)
	<-canceled
	if err := <-failed; err == nil {
		t.Error("ReKey succeeded without an unseal key")
	}
	if open, canceled := srv.state(); open != "" || !slices.Equal(canceled, []string{"nonce-1"}) {
		t.Errorf("the server canceled %q and has %q open, want nonce-1 canceled and none open", canceled, open)
	}
}

// When the start fails, a rekey may be open on the server all the same, and
// safe never learned which.
func TestReKeyInterruptedDuringAFailedStartClaimsNothing(t *testing.T) {
	v, srv := newRekeyServer(t)
	srv.onStart = func() { panic(http.ErrAbortHandler) }

	var interrupt func() time.Duration
	stderr := captureStderr(t, func() {
		if _, err := v.ReKeyWithInterrupt(1, 1, nil, func(fn func() time.Duration) { interrupt = fn }); err == nil {
			t.Error("ReKeyWithInterrupt succeeded without a rekey")
		}
		interrupt()
	})
	if open, canceled := srv.state(); open == "" || len(canceled) != 0 {
		t.Fatalf("the server canceled %q and has %q open, want a rekey open", canceled, open)
	}
	if !strings.Contains(stderr, "Failed to cancel") || strings.Contains(stderr, "nothing to cancel") {
		t.Errorf("safe does not own up to a rekey it could not cancel:\n%s", stderr)
	}
}
