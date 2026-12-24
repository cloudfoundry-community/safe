package vault

import (
	"context"
	"crypto"
	"net/http"
	"time"
)

// TunedTransportForTest digs the tuned *http.Transport out from under v's
// retrying round tripper for tests in vault_test, the external test
// package, which cannot reach the unexported retryTransport type. ok is
// false when the client's transport is not the expected wrapping.
func TunedTransportForTest(v *Vault) (tr *http.Transport, ok bool) {
	rt, ok := v.client.Client.Client.Transport.(*retryTransport)
	if !ok {
		return nil, false
	}
	tr, ok = rt.next.(*http.Transport)
	return tr, ok
}

// SetRetrySleepForTest replaces v's retry backoff sleep so tests can
// record requested waits instead of serving them. It reports false when
// v's transport is not the retrying round tripper.
func SetRetrySleepForTest(v *Vault, fn func(ctx context.Context, d time.Duration) error) bool {
	rt, ok := v.client.Client.Client.Transport.(*retryTransport)
	if !ok {
		return false
	}
	rt.sleep = fn
	return true
}

// SetCASSleepForTest replaces v's check-and-set retry backoff sleep so
// tests can record requested waits instead of serving them. Call the
// returned restore func (typically via t.Cleanup) to put the real sleep
// back.
func SetCASSleepForTest(v *Vault, fn func(ctx context.Context, d time.Duration) error) (restore func()) {
	orig := v.casSleep
	v.casSleep = fn
	return func() { v.casSleep = orig }
}

// SetSealSleepForTest replaces the wait between the seal-status polls that
// v.Unseal makes, so tests can count the waits instead of serving them. Call
// the returned restore func (typically via t.Cleanup) to put the real one back.
func SetSealSleepForTest(v *Vault, fn func(ctx context.Context, d time.Duration) error) (restore func()) {
	orig := v.sealSleep
	v.sealSleep = fn
	return func() { v.sealSleep = orig }
}

// CASBackoffCeilingForTest exposes the upper bound the check-and-set retry
// backoff draws under for retry pass number attempt (1-based), for tests
// in vault_test that assert the schedule stays bounded without pinning the
// random jitter itself.
func CASBackoffCeilingForTest(attempt int) time.Duration {
	return casBackoffCeiling(attempt)
}

// SetDhparamGenForTest overrides the package's DH parameter generator seam
// for tests in vault_test, the external test package, which cannot reach
// the unexported dhparamGen var directly. Call the returned restore func
// (typically via t.Cleanup) to put the real generator back.
func SetDhparamGenForTest(fn func(ctx context.Context, bits int) (string, error)) (restore func()) {
	orig := dhparamGen
	dhparamGen = fn
	return func() { dhparamGen = orig }
}

// SetSSHKeyGenForTest overrides the package's SSH keypair generator seam
// for tests in vault_test, the external test package, which cannot reach
// the unexported sshkeyGen var directly. Call the returned restore func
// (typically via t.Cleanup) to put the real generator back.
func SetSSHKeyGenForTest(fn func(bits int) (private, public, fingerprint string, err error)) (restore func()) {
	orig := sshkeyGen
	sshkeyGen = fn
	return func() { sshkeyGen = orig }
}

// SetGenerateKeyForTest overrides the package's key generator seam for
// tests in vault_test, the external test package, which cannot reach the
// unexported generateKeyFn var directly. Call the returned restore func
// (typically via t.Cleanup) to put the real generator back.
func SetGenerateKeyForTest(fn func(spec KeySpec) (crypto.Signer, error)) (restore func()) {
	orig := generateKeyFn
	generateKeyFn = fn
	return func() { generateKeyFn = orig }
}

// SetYAMLMarshalForTest overrides the package's YAML encoder seam for tests
// in vault_test, the external test package, which cannot reach the
// unexported yamlMarshal var directly. Call the returned restore func
// (typically via t.Cleanup) to put the real encoder back.
func SetYAMLMarshalForTest(fn func(v any) ([]byte, error)) (restore func()) {
	orig := yamlMarshal
	yamlMarshal = fn
	return func() { yamlMarshal = orig }
}
