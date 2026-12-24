package vault

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
)

// newRekeyServer starts a server that accepts a rekey needing one key. It
// counts the cancels it is sent, and once hang is set it leaves them
// unanswered until the test is over.
func newRekeyServer(t *testing.T) (v *Vault, cancels *atomic.Int32, hang *atomic.Bool) {
	t.Helper()
	cancels, hang = &atomic.Int32{}, &atomic.Bool{}
	over := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/sys/rekey/update":
			_, _ = w.Write([]byte(`{"complete":true,"keys":["new-key"],"keys_base64":["new-key"]}`))
		case r.Method == http.MethodDelete:
			cancels.Add(1)
			if hang.Load() {
				<-over
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"started":true,"nonce":"n","t":1,"n":1,"progress":0,"required":1}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(over) })

	v, err := NewVault(VaultConfig{URL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v, cancels, hang
}

// ReKeyWithInterrupt offers the cancel for exactly as long as there is a
// rekey to cancel.
func TestReKeyWithInterruptOffersTheCancelUntilItIsOver(t *testing.T) {
	for name, tc := range map[string]struct {
		input string
		fails bool
	}{
		"finished": {input: "old-key\n"},
		"aborted":  {input: "", fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			v, _, _ := newRekeyServer(t)
			prompt.SetReader(strings.NewReader(tc.input))
			t.Cleanup(func() { prompt.SetReader(nil) })

			var offered []bool
			_, err := v.ReKeyWithInterrupt(1, 1, nil, func(cancel func()) {
				offered = append(offered, cancel != nil)
			})
			if (err != nil) != tc.fails {
				t.Fatalf("ReKeyWithInterrupt returned %v, want an error: %v", err, tc.fails)
			}
			if len(offered) < 2 || !offered[0] || offered[len(offered)-1] {
				t.Errorf("the cancel was offered as %v, want it offered first and withdrawn last", offered)
			}
		})
	}
}

// interruptingReader runs the cancel in the middle of the unseal key prompt,
// the way a signal would, and then ends the input.
type interruptingReader struct{ interrupt func() }

func (r interruptingReader) Read([]byte) (int, error) {
	r.interrupt()
	return 0, io.EOF
}

func TestReKeyInterruptCancelsOnTheServerOnce(t *testing.T) {
	v, cancels, _ := newRekeyServer(t)
	var cancel func()
	prompt.SetReader(interruptingReader{func() { cancel() }})
	t.Cleanup(func() { prompt.SetReader(nil) })

	_, err := v.ReKeyWithInterrupt(1, 1, nil, func(fn func()) {
		if fn != nil {
			cancel = fn
		}
	})
	if !errors.Is(err, io.EOF) {
		t.Fatalf("ReKeyWithInterrupt returned %v, want it to wrap io.EOF", err)
	}
	// One cancel clears the way at the start; the other is the interrupt's.
	if n := cancels.Load(); n != 2 {
		t.Errorf("the server saw %d cancels, want 2", n)
	}
}

// The process waits for the cancel before it exits, so a server that has
// stopped answering must not hold it.
func TestReKeyCancelGivesUpOnASilentServer(t *testing.T) {
	saved := rekeyCancelTimeout
	rekeyCancelTimeout = 100 * time.Millisecond
	t.Cleanup(func() { rekeyCancelTimeout = saved })

	v, cancels, hang := newRekeyServer(t)
	prompt.SetReader(interruptingReader{func() { hang.Store(true) }})
	t.Cleanup(func() { prompt.SetReader(nil) })

	done := make(chan error, 1)
	go func() {
		_, err := v.ReKey(1, 1, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("ReKey succeeded without an unseal key")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReKey is still waiting for a server that does not answer")
	}
	if n := cancels.Load(); n != 2 {
		t.Errorf("the server saw %d cancels, want 2", n)
	}
}
