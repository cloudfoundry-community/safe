package cli

// signalHold decides when a signal may end safe while an answer is due that the
// server gives only once.
//
// captureStderr mutates os.Stderr, and the teardown is one slot for the whole
// process — do NOT add t.Parallel to any test in this file.

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitAMinute() time.Duration { return time.Minute }

func TestSignalHoldGivesUpAtItsLimit(t *testing.T) {
	var before os.Signal
	setSignalTeardown(func(sig os.Signal) { before = sig })
	t.Cleanup(func() { setSignalTeardown(nil) })
	h := holdSignals("The keys may have changed.", func() time.Duration { return 20 * time.Millisecond })
	defer h.release()

	stderr := captureStderr(t, func() { signalTeardown()(syscall.SIGTERM) })
	for _, want := range []string{"waiting for the Vault", "did not answer within 20ms", "The keys may have changed."} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not say %q:\n%s", want, stderr)
		}
	}
	if before != syscall.SIGTERM {
		t.Errorf("the teardown from before got %v, want SIGTERM", before)
	}
}

func TestSignalHoldIsSilentWhenThereIsNothingToWaitFor(t *testing.T) {
	h := holdSignals("unused", func() time.Duration { return 0 })
	stderr := captureStderr(t, func() { signalTeardown()(syscall.SIGTERM) })
	if stderr != "" {
		t.Errorf("unexpected output:\n%s", stderr)
	}
	if sig := h.release(); sig != nil {
		t.Errorf("release returned %v for a signal that has been dealt with", sig)
	}
}

func TestSignalHoldReleaseTellsTheCommandAboutTheSignal(t *testing.T) {
	h := holdSignals("unused", waitAMinute)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	stderr := os.Stderr
	os.Stderr = w
	// Not done before the test is: after the release it leaves the exit to the
	// command, and gives it time.
	go h.wait(syscall.SIGHUP)
	// It has taken note of the signal when it says something.
	_, err = r.Read(make([]byte, 512))
	os.Stderr = stderr
	if err != nil {
		t.Fatalf("reading what the hold said: %v", err)
	}
	for range 2 {
		if sig := h.release(); sig != syscall.SIGHUP {
			t.Errorf("release returned %v, want SIGHUP", sig)
		}
	}
	if signalTeardown() != nil {
		t.Error("the hold is still installed after its release")
	}
}

// waitForSignals looks the teardown up before it calls it, so a release can come
// in between. The signal then belongs to the teardown from before.
func TestSignalHoldHandsALateSignalToTheTeardownBefore(t *testing.T) {
	var got os.Signal
	setSignalTeardown(func(sig os.Signal) { got = sig })
	t.Cleanup(func() { setSignalTeardown(nil) })
	h := holdSignals("unused", waitAMinute)
	late := signalTeardown()
	if sig := h.release(); sig != nil {
		t.Errorf("release returned %v, want no signal", sig)
	}

	late(syscall.SIGTERM)
	if got != syscall.SIGTERM {
		t.Errorf("the teardown from before got %v, want SIGTERM", got)
	}
	got = nil
	signalTeardown()(syscall.SIGQUIT)
	if got != syscall.SIGQUIT {
		t.Error("the teardown from before was not put back")
	}
}
