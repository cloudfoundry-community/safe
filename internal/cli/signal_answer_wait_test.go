//go:build unix

package cli

// The server gives out new unseal keys once, in its answer to the last key of a
// rekey or to init. A signal that comes in while safe waits for that answer
// must not end safe before it has shown them.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// heldAnswer serves handler, except that it keeps back the answer to the PUT
// on path which last picks, counting from 1, once the handler has dealt with
// the request. drop closes the connection instead of answering it.
type heldAnswer struct {
	handler http.Handler
	path    string
	last    int
	drop    bool

	dealt   chan struct{} // closed when the server has dealt with the request
	release chan struct{} // to be closed when the answer may go out
	seen    int
}

func (h *heldAnswer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != h.path || r.Method != http.MethodPut {
		h.handler.ServeHTTP(w, r)
		return
	}
	//safe sends one key at a time, so nothing else counts meanwhile.
	h.seen++
	if h.seen != h.last {
		h.handler.ServeHTTP(w, r)
		return
	}
	answer := httptest.NewRecorder()
	h.handler.ServeHTTP(answer, r)
	close(h.dealt)
	<-h.release
	if h.drop {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(answer.Code)
	_, _ = w.Write(answer.Body.Bytes())
}

// interruptWhileHeld runs safe against h, sends it SIGTERM and then SIGINT
// while the answer is held back, and lets the answer go after that.
func interruptWhileHeld(t *testing.T, h *heldAnswer, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	h.dealt, h.release = make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	released := false
	release := func() {
		if !released {
			released = true
			close(h.release)
		}
	}
	t.Cleanup(release)

	cmd := exec.Command(safeBinary(t), args...)
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "SAFE_TARGET=",
		"VAULT_ADDR="+srv.URL, "VAULT_TOKEN=test-token")
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting safe: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})

	select {
	case <-h.dealt:
	case <-exited:
		t.Fatalf("safe ended before the server had its last request:\n%s", errOut.String())
	case <-time.After(20 * time.Second):
		t.Fatalf("safe never sent its last request:\n%s", errOut.String())
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("delivering SIGTERM: %v", err)
	}
	// Until safe says that it waits, it has not dealt with the first signal.
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(errOut.String(), "waiting for the Vault"); {
		select {
		case <-exited:
			t.Fatalf("the signal ended safe before the answer came; stdout:\n%s\nstderr:\n%s", out.String(), errOut.String())
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("safe never said that it is waiting; stderr:\n%s", errOut.String())
		}
	}
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("delivering SIGINT: %v", err)
	}
	select {
	case <-exited:
		t.Fatalf("the second signal ended safe before the answer came; stderr:\n%s", errOut.String())
	case <-time.After(300 * time.Millisecond):
	}

	release()
	select {
	case <-exited:
	case <-time.After(20 * time.Second):
		t.Fatalf("safe did not exit after the answer; stderr:\n%s", errOut.String())
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

func TestSignalDuringTheLastRekeyKeyStillShowsTheNewKeys(t *testing.T) {
	fake := &fakeRekeyVault{
		required: 2,
		newKeys:  []string{"new-key-one", "new-key-two"},
		kv:       &cliFakeVault{data: map[string]map[string]string{}},
	}
	held := &heldAnswer{handler: fake, path: "/v1/sys/rekey/update", last: 2}
	stdout, stderr, code := interruptWhileHeld(t, held, "old-one\nold-two\n",
		"rekey", "--keys", "2", "--threshold", "2")

	want := "Your Vault has been re-keyed. Please take note of your new unseal keys and store them safely!\n" +
		"Unseal key 1: new-key-one\nUnseal key 2: new-key-two\n"
	if stdout != want {
		t.Errorf("stdout is\n%s\nwant\n%s", stdout, want)
	}
	if code != 1 {
		t.Errorf("safe exited %d, want 1", code)
	}
	if strings.Contains(stderr, "canceled") {
		t.Errorf("safe claims a cancel after the rekey completed:\n%s", stderr)
	}
	saved := fake.kv.get("secret/vault/seal/keys")
	if saved["key1"] != "new-key-one" || saved["key2"] != "new-key-two" {
		t.Errorf("the saved seal keys are %v, want the new ones", saved)
	}
	if !strings.Contains(stderr, "shown and saved to secret/vault/seal/keys") {
		t.Errorf("safe does not say that it saved the new keys:\n%s", stderr)
	}
}

func TestSignalDuringAFailedRekeyKeyCancelsTheRekey(t *testing.T) {
	fake := &fakeRekeyVault{
		required:  1,
		refuseKey: true,
		kv:        &cliFakeVault{data: map[string]map[string]string{}},
	}
	held := &heldAnswer{handler: fake, path: "/v1/sys/rekey/update", last: 1}
	stdout, stderr, code := interruptWhileHeld(t, held, "wrong\n", "rekey", "--keys", "1")

	if stdout != "" || code != 1 {
		t.Errorf("safe exited %d, want 1 and no output; stdout:\n%s", code, stdout)
	}
	if nonce := fake.openNonce(); nonce != "" {
		t.Errorf("rekey %s is still open on the server", nonce)
	}
	for _, want := range []string{"rekey canceled successfully", "key submission failed"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not say %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "may have completed") {
		t.Errorf("safe says that a canceled rekey may have completed:\n%s", stderr)
	}
}

func TestLostAnswerToTheLastRekeyKeyIsNotCalledACancel(t *testing.T) {
	fake := &fakeRekeyVault{
		required: 1,
		newKeys:  []string{"new-key-one"},
		kv:       &cliFakeVault{data: map[string]map[string]string{}},
	}
	held := &heldAnswer{handler: fake, path: "/v1/sys/rekey/update", last: 1, drop: true}
	_, stderr, code := interruptWhileHeld(t, held, "old\n", "rekey", "--keys", "1")

	if code != 1 {
		t.Errorf("safe exited %d, want 1", code)
	}
	if strings.Contains(stderr, "canceled successfully") {
		t.Errorf("safe claims a cancel that never happened:\n%s", stderr)
	}
	if !strings.Contains(stderr, "may have completed") {
		t.Errorf("safe does not say that the rekey may have completed:\n%s", stderr)
	}
}

func TestSignalDuringInitStillShowsTheKeysAndToken(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"text": {args: []string{"init", "--single"}, want: "Unseal Key #1: seal-key\nInitial Root Token: root-token\n"},
		"json": {args: []string{"init", "--single", "--json"}, want: "{\n  \"seal_keys\": [\n    \"seal-key\"\n  ],\n  \"root_token\": \"root-token\"\n}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newSealFake(t, true)
			held := &heldAnswer{handler: fake, path: "/v1/sys/init", last: 1}
			stdout, stderr, code := interruptWhileHeld(t, held, "", tc.args...)

			if !strings.HasPrefix(stdout, tc.want) || (name == "json" && stdout != tc.want) {
				t.Errorf("stdout is\n%s\nwant\n%s", stdout, tc.want)
			}
			if code != 1 {
				t.Errorf("safe exited %d, want 1", code)
			}
			if !strings.Contains(stderr, "still sealed") {
				t.Errorf("safe does not say that the Vault is still sealed:\n%s", stderr)
			}
			if !fake.isSealed() {
				t.Error("safe went on to unseal the Vault after the signal")
			}
		})
	}
}

func TestLostAnswerToInitSaysTheVaultMayBeInitialized(t *testing.T) {
	held := &heldAnswer{handler: newSealFake(t, true), path: "/v1/sys/init", last: 1, drop: true}
	stdout, stderr, code := interruptWhileHeld(t, held, "", "init", "--single")
	if stdout != "" || code != 1 {
		t.Errorf("safe exited %d, want 1 and no output; stdout:\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "may have been initialized") {
		t.Errorf("safe does not say that the Vault may have been initialized:\n%s", stderr)
	}
}
