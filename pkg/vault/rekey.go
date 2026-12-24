package vault

import (
	"fmt"
	"os"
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

func (v *Vault) cancelRekey(termState *term.State) {
	if termState != nil {
		_ = term.Restore(int(os.Stdin.Fd()), termState)
	}

	done := make(chan error, 1)
	go func() { done <- v.client.Client.RekeyCancel() }()

	var err error
	select {
	case err = <-done:
	case <-time.After(rekeyCancelTimeout):
		err = fmt.Errorf("the Vault did not answer within %s", rekeyCancelTimeout)
	}
	if err != nil {
		_, _ = ansi.Fprintf(os.Stderr, "Failed to cancel rekey process: %s\n", err.Error())
		return
	}

	_, _ = ansi.Fprintf(os.Stderr, "@y{Vault rekey canceled successfully}\n")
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
	err := v.client.Client.RekeyCancel()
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

	var once sync.Once
	cancel := func() { once.Do(func() { v.cancelRekey(termState) }) }
	// Offered before the rekey starts, so that no signal can arrive between
	// the server starting it and the caller being able to cancel it.
	onInterrupt(cancel)
	defer onInterrupt(nil)

	backup := len(pgpKeys) > 0
	rekey, err := v.client.Client.NewRekey(vaultkv.RekeyConfig{
		Shares:    unsealKeyCount,
		Threshold: numToUnseal,
		PGPKeys:   pgpKeys,
		Backup:    backup,
	})
	if err != nil {
		return nil, fmt.Errorf("an error occurred when starting a new rekey operation: %w", err)
	}

	// we successfully started a rekey, we should now cancel on failure, unless we finish rekeying
	var shouldCancelRekey = true
	defer func() {
		if shouldCancelRekey {
			cancel()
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
