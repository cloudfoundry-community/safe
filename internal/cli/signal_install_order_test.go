//go:build unix

package cli

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// Main calls Signals before it does anything else. A signal that arrives right
// after that has to find the handler in place, or safe dies of the signal with
// the terminal left as it was.
func TestSignalsReturnsWithItsHandlersInPlace(t *testing.T) {
	caught := make(chan os.Signal, 1)
	setSignalTeardown(func(sig os.Signal) {
		caught <- sig
		//The real hook ends the process here. This one ends the goroutine, so
		// that the exit after it is not reached.
		runtime.Goexit()
	})
	t.Cleanup(func() {
		signal.Reset(syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP)
		setSignalTeardown(nil)
	})

	returned := make(chan struct{})
	go func() {
		Signals()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(10 * time.Second):
		t.Fatal("Signals did not return, so its caller cannot tell when the handlers are in place")
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case sig := <-caught:
		if sig != syscall.SIGHUP {
			t.Errorf("caught %v, want SIGHUP", sig)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the signal was not caught")
	}
}
