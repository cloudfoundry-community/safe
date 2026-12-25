package cli

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jhunt/go-ansi"
	"golang.org/x/term"

	"github.com/cloudfoundry-community/safe/pkg/rc"
)

// signalTeardownMu guards signalTeardownFn, the hook a running command
// installs when a signal must not end it bare. `safe local` uses it so that
// SIGTERM/SIGQUIT/SIGHUP reach its own cleanup -- killing the child engine,
// removing its temp config, and restoring the previous target -- and `safe
// rekey` uses it to cancel the rekey on the server, or to wait for the new keys
// if it is too late for that. `safe init` and `safe local` wait for the keys of
// a new Vault in the same way; see signalHold. Only one command runs at a time
// in this process, so a single package-level slot is enough.
var (
	signalTeardownMu sync.Mutex
	signalTeardownFn func(os.Signal)
)

// setSignalTeardown installs fn as the signal-driven teardown for the running
// command. Pass nil to clear it once the command is done -- after that point
// there is nothing left for a signal to tear down, and Signals() must go back
// to exiting bare for every other command.
func setSignalTeardown(fn func(os.Signal)) {
	signalTeardownMu.Lock()
	defer signalTeardownMu.Unlock()
	signalTeardownFn = fn
}

func signalTeardown() func(os.Signal) {
	signalTeardownMu.Lock()
	defer signalTeardownMu.Unlock()
	return signalTeardownFn
}

// signalExitGrace is how long a command that a signal has interrupted gets to
// report and exit by itself, once it no longer holds the signal up.
const signalExitGrace = 10 * time.Second

// signalHold keeps a signal from ending safe while a command waits for an
// answer that the server gives only once, and until that answer is shown.
type signalHold struct {
	// interrupt runs when a signal comes in. It returns how long the answer
	// can take, or zero if there is nothing to wait for.
	interrupt func() time.Duration
	// uncertain is what to tell the operator if the answer never comes.
	uncertain string
	// previous is the teardown that was installed before, or nil.
	previous func(os.Signal)

	mu       sync.Mutex
	caught   os.Signal
	over     bool
	released chan struct{} // closed once over is set
}

// holdSignals installs a signalHold in place of the running command's teardown.
// The command has to release it.
func holdSignals(uncertain string, interrupt func() time.Duration) *signalHold {
	h := &signalHold{interrupt: interrupt, uncertain: uncertain, released: make(chan struct{})}
	signalTeardownMu.Lock()
	defer signalTeardownMu.Unlock()
	h.previous = signalTeardownFn
	signalTeardownFn = h.wait
	return h
}

// wait is the teardown while h is held. It returns when safe has to exit.
// waitForSignals takes one signal at a time, so while it is in here, another
// signal changes nothing.
func (h *signalHold) wait(sig os.Signal) {
	limit := h.interrupt()
	if limit == 0 {
		return
	}

	h.mu.Lock()
	over := h.over
	if !over {
		h.caught = sig
	}
	h.mu.Unlock()
	if over {
		// The signal came in just before the release, and the command no
		// longer knows to stop for it.
		if h.previous != nil {
			h.previous(sig)
		}
		return
	}

	_, _ = ansi.Fprintf(os.Stderr, "\n@Y{Caught a signal (%s). safe is waiting for the Vault to answer, and exits after that.}\n", sig)
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	select {
	case <-h.released:
		// The command knows about the signal now. It has the outcome to report,
		// and ends the process with status 1 when it has done so.
		time.Sleep(signalExitGrace)
	case <-timeout.C:
		_, _ = ansi.Fprintf(os.Stderr, "@R{!! The Vault did not answer within %s.}\n@R{!! %s}\n", limit, h.uncertain)
		if h.previous != nil {
			h.previous(sig)
		}
	}
}

// release puts back the teardown from before and returns the signal that came
// in meanwhile, or nil if there was none. After a signal the command has to end
// safe with status 1 and do nothing else that takes long. Only the first
// release counts. A nil h holds nothing.
func (h *signalHold) release() os.Signal {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.over {
		h.over = true
		setSignalTeardown(h.previous)
		close(h.released)
	}
	return h.caught
}

// Signals takes over the signals that end safe. The handlers are in place when
// it returns, so a signal that comes in from then on cannot miss them.
func Signals() {
	//When stdin is not a terminal there is no state to put back, and prev is
	// nil. Restore dereferences the state it is handed, so restoring nil
	// turned the clean exit below into a panic: a piped safe that caught
	// Ctrl-C died of a nil pointer instead of leaving with status 1.
	prev, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		prev = nil
	}

	s := make(chan os.Signal, 1)
	// SIGHUP is here for `tmux kill-session`, which ends a pane that way.
	// Left to its default it would kill safe and leave a `safe local`
	// engine running, because the engines treat SIGHUP as a config reload.
	signal.Notify(s, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP)
	go waitForSignals(s, prev)
}

// waitForSignals ends the process on the first signal from s, putting the
// terminal back to prev unless that is nil.
func waitForSignals(s <-chan os.Signal, prev *term.State) {
	for sig := range s {
		// First, because a hook below may end the process itself.
		rc.Cleanup()

		// A running `safe local` owns its own teardown -- its child engine,
		// temp config, and registered target need cleaning up in a way this
		// generic handler knows nothing about. SIGINT never reaches here for
		// it (ignored deliberately, see cmdLocal), so this only fires for
		// SIGTERM/SIGQUIT/SIGHUP while one is active. Its hook ends the
		// process itself, the same way die() already does for every other
		// `safe local` failure path. The hook of `safe rekey` returns, and
		// leaves the terminal and the exit to the lines below.
		if fn := signalTeardown(); fn != nil {
			fn(sig)
		}
		if prev != nil {
			_ = term.Restore(int(os.Stdin.Fd()), prev)
		}
		os.Exit(1)
	}
}
