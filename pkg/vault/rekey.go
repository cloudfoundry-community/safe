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
				done <- result{came: rekeyNotOpen}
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
		switch {
		case r.err != nil:
			_, _ = ansi.Fprintf(os.Stderr, "Failed to cancel rekey process: %s\n", r.err.Error())
		case r.came == rekeyNotOurs:
			_, _ = ansi.Fprintf(os.Stderr, "@Y{This rekey is no longer open on the Vault. The one that is open was started by somebody else, so it was left alone.}\n")
		case r.came == rekeyNotOpen:
			_, _ = ansi.Fprintf(os.Stderr, "@Y{This rekey is no longer open on the Vault, so there was nothing to cancel.}\n")
		default:
			_, _ = ansi.Fprintf(os.Stderr, "@y{Vault rekey canceled successfully}\n")
		}
	})
}

// ReKey replaces the unseal keys of the Vault with new ones, prompting for the
// current keys, and returns the new keys. It cancels the rekey on the server
// if it fails, but not if a signal ends the process; see ReKeyWithInterrupt.
func (v *Vault) ReKey(unsealKeyCount, numToUnseal int, pgpKeys []string) ([]string, error) {
	return v.ReKeyWithInterrupt(unsealKeyCount, numToUnseal, pgpKeys, func(func()) {})
}

// ReKeyWithInterrupt is ReKey for a caller that handles signals. It passes
// onInterrupt a function that cancels the rekey on the server, for the caller
// to run before a signal ends the process, and passes it nil once there is
// nothing left to cancel. The prompts block on stdin, so a signal cannot be
// answered from here.
func (v *Vault) ReKeyWithInterrupt(unsealKeyCount, numToUnseal int, pgpKeys []string, onInterrupt func(cancel func())) ([]string, error) {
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
	onInterrupt(attempt.cancel)
	defer onInterrupt(nil)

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
