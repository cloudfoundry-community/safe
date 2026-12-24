package cli

import (
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/term"

	"github.com/cloudfoundry-community/safe/pkg/rc"
)

// signalTeardownMu guards signalTeardownFn, the hook a running command
// installs when a signal must not end it bare. `safe local` uses it so that
// SIGTERM/SIGQUIT/SIGHUP reach its own cleanup -- killing the child engine,
// removing its temp config, and restoring the previous target -- and `safe
// rekey` uses it to cancel the rekey on the server. Only one command runs at
// a time in this process, so a single package-level slot is enough.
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
