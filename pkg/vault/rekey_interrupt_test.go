package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
)

// rekeyServer is a server that takes a rekey needing one key, and refuses to
// cancel it for a request that does not carry its nonce.
type rekeyServer struct {
	mu       sync.Mutex
	nonce    string   // of the rekey in progress, or empty
	starts   int      // how many rekeys were started
	canceled []string // the nonce of each rekey canceled

	// hang leaves every request unanswered until the test is over.
	hang bool
	// onStart, if set, runs before the request to start a rekey is answered.
	onStart func()
}

func (s *rekeyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/sys/rekey/update":
		s.nonce = ""
		_, _ = w.Write([]byte(`{"complete":true,"keys":["new-key"],"keys_base64":["new-key"]}`))
	case r.URL.Path != "/v1/sys/rekey/init":
		_, _ = w.Write([]byte(`{"initialized":true}`))
	case r.Method == http.MethodDelete:
		if s.nonce != "" && cancelNonce(r) != s.nonce {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["failed to cancel rekey: invalid request"]}`))
			return
		}
		s.canceled = append(s.canceled, s.nonce)
		s.nonce = ""
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		s.starts++
		s.nonce = fmt.Sprintf("nonce-%d", s.starts)
		if s.onStart != nil {
			s.onStart()
		}
		_, _ = w.Write([]byte(`{}`))
	default:
		_, _ = fmt.Fprintf(w, `{"started":%t,"nonce":%q,"t":1,"n":1,"progress":0,"required":1}`, s.nonce != "", s.nonce)
	}
}

// cancelNonce returns the nonce that a request to cancel a rekey carries in its
// body, or nothing if it has none.
func cancelNonce(r *http.Request) string {
	var body struct {
		Nonce string `json:"nonce"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	return body.Nonce
}

// open replaces the rekey in progress with the one that nonce names, and
// returns the nonce of the one before.
func (s *rekeyServer) open(nonce string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.nonce
	s.nonce = nonce
	return before
}

func (s *rekeyServer) state() (nonce string, canceled []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nonce, slices.Clone(s.canceled)
}

func newRekeyServer(t *testing.T) (*Vault, *rekeyServer) {
	t.Helper()
	s := &rekeyServer{}
	over := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		hang := s.hang
		s.mu.Unlock()
		if hang {
			<-over
		}
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(over) })

	v, err := NewVault(VaultConfig{URL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v, s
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
			v, _ := newRekeyServer(t)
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
	v, srv := newRekeyServer(t)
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
	if open, canceled := srv.state(); open != "" || !slices.Equal(canceled, []string{"nonce-1"}) {
		t.Errorf("the server canceled %q and has %q open, want nonce-1 canceled and none open", canceled, open)
	}
}

// The process waits for the cancel before it exits, so a server that has
// stopped answering must not hold it.
func TestReKeyCancelGivesUpOnASilentServer(t *testing.T) {
	saved := rekeyCancelTimeout
	rekeyCancelTimeout = 100 * time.Millisecond
	t.Cleanup(func() { rekeyCancelTimeout = saved })

	v, srv := newRekeyServer(t)
	prompt.SetReader(interruptingReader{func() {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		srv.hang = true
	}})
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
}
