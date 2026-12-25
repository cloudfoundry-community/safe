package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
	"github.com/cloudfoundry-community/vaultkv"
	"github.com/jhunt/go-ansi"
	"golang.org/x/term"
)

// rekeyCancelTimeout bounds the wait for the server to confirm a canceled
// rekey. safe is on its way out by then, and the client's own timeout and
// retries would hold it for minutes if the server had gone away.
var rekeyCancelTimeout = 5 * time.Second

// RekeyUncertain warns the operator when every unseal key was sent and the
// server's answer, which holds the new keys, did not arrive.
const RekeyUncertain = "The rekey may have completed, and then the old unseal keys no longer work. Do not seal or restart the Vault until you know which keys open it."

// rekeyCancel is what came of asking the server to cancel a rekey.
type rekeyCancel int

const (
	// rekeyCanceled means that the server has forgotten the rekey.
	rekeyCanceled rekeyCancel = iota
	// rekeyNotOpen means that no rekey was in progress.
	rekeyNotOpen
	// rekeyNotOurs means that the rekey in progress is another one, which was
	// left alone.
	rekeyNotOurs
)

// cancelOpenRekey cancels the rekey in progress on the server, if there is one.
// Given a nonce, it cancels only the rekey that the nonce names. vaultkv's own
// RekeyCancel sends no nonce, and Vault refuses to cancel a rekey without it.
func (v *Vault) cancelOpenRekey(nonce string) (rekeyCancel, error) {
	rekey, err := v.client.Client.CurrentRekey()
	if vaultkv.IsNotFound(err) {
		return rekeyNotOpen, nil
	}
	if err != nil {
		return rekeyNotOpen, err
	}
	open := rekey.State().Nonce
	if nonce != "" && open != nonce {
		return rekeyNotOurs, nil
	}

	body, err := json.Marshal(map[string]string{"nonce": open})
	if err != nil {
		return rekeyNotOpen, err
	}
	resp, err := v.client.Client.Curl(http.MethodDelete, "sys/rekey/init", nil, bytes.NewReader(body))
	if err != nil {
		return rekeyNotOpen, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var answer struct {
			Errors []string `json:"errors"`
		}
		// Whatever sits in front of the Vault may answer with something other
		// than JSON. The status has to do then.
		if json.NewDecoder(resp.Body).Decode(&answer) != nil || len(answer.Errors) == 0 {
			return rekeyNotOpen, errors.New(resp.Status)
		}
		return rekeyNotOpen, fmt.Errorf("%s: %s", resp.Status, strings.Join(answer.Errors, "\n"))
	}
	return rekeyCanceled, nil
}

// rekeyAttempt is the rekey that one call of ReKeyWithInterrupt started.
type rekeyAttempt struct {
	vault     *Vault
	termState *term.State // to go back to, or nil if stdin is not a terminal

	// started is closed once the server has answered the request to start the
	// rekey. nonce is set before that, and stays empty if the start failed.
	started chan struct{}
	nonce   string

	cancelOnce sync.Once

	// Between them these two settle whether a signal or the last unseal key
	// came first. At most one of them is ever set.
	mu          sync.Mutex
	interrupted bool
	submitted   time.Duration // how long the submission may take, once it began
}

// submit claims the attempt for the submission of so many keys. It returns
// false if a signal was first, and then no key may be sent.
func (a *rekeyAttempt) submit(keys int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.interrupted {
		return false
	}
	// Every key is a request of its own, and one that fails can take another
	// to find out why. After that comes the cancel.
	a.submitted = time.Duration(keys+1)*RequestTimeout + rekeyCancelTimeout
	return true
}

func (a *rekeyAttempt) submission() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.submitted
}

// interrupt cancels the rekey, unless its keys are already on their way to the
// server. In that case it returns how long to wait for the outcome.
func (a *rekeyAttempt) interrupt() time.Duration {
	a.mu.Lock()
	wait := a.submitted
	a.interrupted = wait == 0
	a.mu.Unlock()
	if wait == 0 {
		a.cancel()
	}
	return wait
}

// cancel cancels the rekey on the server and tells the operator what came of
// it. Only the first call does anything, and the others wait for it.
func (a *rekeyAttempt) cancel() {
	a.cancelOnce.Do(func() {
		if a.termState != nil {
			_ = term.Restore(int(os.Stdin.Fd()), a.termState)
		}

		type result struct {
			came rekeyCancel
			err  error
		}
		done := make(chan result, 1)
		go func() {
			// A signal can come in while the server is still starting the
			// rekey, and what to cancel is not known before it has.
			<-a.started
			if a.nonce == "" {
				done <- result{err: errors.New("the Vault did not say which rekey it started, if any")}
				return
			}
			came, err := a.vault.cancelOpenRekey(a.nonce)
			done <- result{came, err}
		}()

		var r result
		select {
		case r = <-done:
		case <-time.After(rekeyCancelTimeout):
			r.err = fmt.Errorf("the Vault did not answer within %s", rekeyCancelTimeout)
		}
		sent := a.submission() > 0
		switch {
		case r.err != nil:
			_, _ = ansi.Fprintf(os.Stderr, "Failed to cancel rekey process: %s\n", r.err.Error())
		case r.came == rekeyNotOurs:
			_, _ = ansi.Fprintf(os.Stderr, "@Y{This rekey is no longer open on the Vault. The one that is open was started by somebody else, so it was left alone.}\n")
		case r.came == rekeyNotOpen && sent:
			_, _ = ansi.Fprintf(os.Stderr, "@Y{This rekey is no longer open on the Vault.}\n")
		case r.came == rekeyNotOpen:
			_, _ = ansi.Fprintf(os.Stderr, "@Y{This rekey is no longer open on the Vault, so there was nothing to cancel.}\n")
		default:
			_, _ = ansi.Fprintf(os.Stderr, "@y{Vault rekey canceled successfully}\n")
		}
		if sent && (r.err != nil || r.came != rekeyCanceled) {
			_, _ = ansi.Fprintf(os.Stderr, "@R{%s}\n", RekeyUncertain)
		}
	})
}

// ReKey replaces the unseal keys of the Vault with new ones, prompting for the
// current keys, and returns the new keys. It cancels the rekey on the server
// if it fails, but not if a signal ends the process; see ReKeyWithInterrupt.
func (v *Vault) ReKey(unsealKeyCount, numToUnseal int, pgpKeys []string) ([]string, error) {
	return v.ReKeyWithInterrupt(unsealKeyCount, numToUnseal, pgpKeys, func(func() time.Duration) {})
}

// ReKeyWithInterrupt is ReKey for a caller that handles signals. The prompts
// block on stdin, so a signal cannot be answered from here. Instead, before the
// rekey starts, onInterrupt is passed a function for the caller to run when a
// signal comes in.
//
// That function returns zero once it has canceled the rekey on the server, and
// the process may end. After the last unseal key has been entered it cancels
// nothing, because the server retires the old keys as soon as it has them all,
// and its one answer holds the new keys. The caller then has to keep the
// process going until it has shown the keys returned from here, or has the
// error, and the function returns the longest that this can take.
func (v *Vault) ReKeyWithInterrupt(unsealKeyCount, numToUnseal int, pgpKeys []string, onInterrupt func(interrupt func() time.Duration)) ([]string, error) {
	// Whoever left a rekey open, a new one cannot start before it is gone.
	_, err := v.cancelOpenRekey("")
	if err != nil {
		return nil, fmt.Errorf("an error occurred when trying to cancel potentially preexisting rekey: %w", err)
	}

	var termState *term.State
	if term.IsTerminal(int(os.Stdin.Fd())) {
		termState, err = term.GetState(int(os.Stdin.Fd()))
		if err != nil {
			return nil, err
		}
	}

	attempt := &rekeyAttempt{vault: v, termState: termState, started: make(chan struct{})}
	// Offered before the rekey starts, so that no signal can arrive between
	// the server starting it and the caller being able to cancel it.
	onInterrupt(attempt.interrupt)

	backup := len(pgpKeys) > 0
	rekey, err := v.client.Client.NewRekey(vaultkv.RekeyConfig{
		Shares:    unsealKeyCount,
		Threshold: numToUnseal,
		PGPKeys:   pgpKeys,
		Backup:    backup,
	})
	if err == nil {
		attempt.nonce = rekey.State().Nonce
	}
	close(attempt.started)
	if err != nil {
		return nil, fmt.Errorf("an error occurred when starting a new rekey operation: %w", err)
	}

	// we successfully started a rekey, we should now cancel on failure, unless we finish rekeying
	var shouldCancelRekey = true
	defer func() {
		if shouldCancelRekey {
			attempt.cancel()
		}
	}()

	givenKeys := make([]string, rekey.Remaining())

	for i := range givenKeys {
		key, err := prompt.SecureE("Unseal Key %d: ", i+1)
		if err != nil {
			// stdin closed before every key arrived, and the set can never
			// be completed. Abort here rather than submitting the partial
			// slice: Submit posts each key to the server in turn, so every
			// key typed so far would be transmitted before the empty
			// entries at the end drew a rejection. The deferred cancel
			// above tells the server to forget the rekey.
			return nil, fmt.Errorf("rekey aborted, unseal key %d was never entered: %w", i+1, err)
		}
		givenKeys[i] = key
	}

	if !attempt.submit(len(givenKeys)) {
		return nil, errors.New("rekey interrupted before the unseal keys were sent to the Vault")
	}
	rekeyDone, err := rekey.Submit(givenKeys...)
	if err != nil {
		return nil, fmt.Errorf("key submission failed: %w", err)
	}
	if !rekeyDone {
		return nil, fmt.Errorf("the rekey did not finish (is somebody else trying to rekey at the same time?)")
	}

	// vault should be rekeyed by here, as our progress met the requirement
	shouldCancelRekey = false

	return rekey.Keys(), nil
}
