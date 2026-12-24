package vault

import (
	"context"
	"fmt"
	"time"

	"github.com/cloudfoundry-community/vaultkv"
)

const (
	// unsealPolls and unsealPollInterval bound how long Unseal waits for the
	// Vault to open once every key has been submitted: just under 5 seconds.
	unsealPolls        = 10
	unsealPollInterval = 500 * time.Millisecond
)

// SealKeys returns the threshold for unsealing the vault
func (v *Vault) SealKeys() (int, error) {
	state, err := v.client.Client.SealStatus()
	if err != nil {
		return 0, err
	}

	return state.Threshold, nil
}

func (v *Vault) Seal() (bool, error) {
	err := v.client.Client.Seal()
	ret := err == nil
	if vaultkv.IsErrStandby(err) {
		err = nil
	}

	return ret, err
}

// Unseal submits keys until the Vault opens, and returns an error if it is
// still sealed after the last of them. Keys beyond the ones it needed are not
// submitted.
func (v *Vault) Unseal(keys []string) error {
	err := v.client.Client.ResetUnseal()
	if err != nil {
		return err
	}

	for _, key := range keys {
		state, err := v.client.Client.Unseal(key)
		if err != nil {
			return err
		}

		if !state.Sealed {
			return nil
		}
	}
	return v.waitUnsealed(len(keys))
}

// waitUnsealed polls the seal status for a few seconds until the Vault reports
// that it is open. A node joining a Raft cluster can lag behind its last key,
// while a Vault that was given the same key twice stays sealed for good.
func (v *Vault) waitUnsealed(submitted int) error {
	for poll := 1; ; poll++ {
		state, err := v.client.Client.SealStatus()
		if err == nil && !state.Sealed {
			return nil
		}
		if poll == unsealPolls {
			if err != nil {
				return fmt.Errorf("could not confirm that the Vault was unsealed: %w", err)
			}
			return fmt.Errorf("the Vault is still sealed after %d key(s), with progress at %d of %d: check that every key was a different one, and that a node joining a Raft cluster can reach its leader",
				submitted, state.Progress, state.Threshold)
		}
		if err := v.sealSleep(context.Background(), unsealPollInterval); err != nil {
			return err
		}
	}
}

func (v *Vault) Sealed() (bool, error) {
	err := v.client.Client.Health(true)
	var isSealed bool
	if err != nil && (vaultkv.IsSealed(err) || vaultkv.IsUninitialized(err)) {
		isSealed = true
		err = nil
	}

	return isSealed, err
}
