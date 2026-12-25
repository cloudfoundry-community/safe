package cli

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cloudfoundry-community/vaultkv"
	fmt "github.com/jhunt/go-ansi"

	"github.com/cloudfoundry-community/safe/pkg/rc"
	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// localVaultURL is where the server cmdLocal starts can be reached: loopback,
// plain HTTP, on the address cmdLocal is actually talking to.
func localVaultURL(address string) string {
	return fmt.Sprintf("http://%s", address)
}

// connectLocal builds a client aimed at the server cmdLocal launched --
// deliberately not connect(), which derives its target from the environment
// as applied from ~/.saferc. Everything cmdLocal does to its server -- the
// readiness poll, Init, Unseal, the mount -- must go to the process it
// started, and no state of ~/.saferc (stale, lost to a concurrent writer, or
// corrupted) may aim those calls anywhere else. Init against a foreign vault
// is the incident this guards against.
func connectLocal(address string, token string) (*vault.Vault, error) {
	return vault.NewVault(vault.VaultConfig{
		URL:   localVaultURL(address),
		Token: token,
	})
}

// effectiveListenerAddress mirrors buildLocalConfig's listener defaults so
// the probe, the client, and the registered target all follow the address
// the rendered config actually tells the engine to bind -- not p.port, which
// a --listener address= override can point at somewhere else entirely.
// tlsEnabled reports whether the effective tls_disable value turns TLS on;
// cmdLocal's automatically-managed listener only ever speaks plain HTTP, so
// a caller seeing tlsEnabled must refuse rather than guess at a scheme.
func effectiveListenerAddress(port int, overrides []string) (address string, tlsEnabled bool, err error) {
	defaults := []hclField{
		{key: "address", val: strconv.Quote(fmt.Sprintf("127.0.0.1:%d", port))},
		{key: "tls_disable", val: "1"},
	}
	fields, err := applyConfigKV(defaults, overrides)
	if err != nil {
		return "", false, err
	}

	address = fmt.Sprintf("127.0.0.1:%d", port)
	tlsDisabled := true
	for _, f := range fields {
		switch f.key {
		case "address":
			if unquoted, uerr := strconv.Unquote(f.val); uerr == nil {
				address = unquoted
			} else {
				address = f.val
			}
		case "tls_disable":
			tlsDisabled = f.val == "1" || f.val == "true"
		}
	}
	return address, !tlsDisabled, nil
}

// waitLocalActive polls /v1/sys/health until the node reports itself active.
// Raft needs a moment after unseal to elect itself leader, and until then
// requests fail with "local node not active". Health answers 200 only for an
// active node; 429 (standby), 500, 503, and connection errors all mean keep
// waiting. Any other status is not something this wait understands, so it
// does not hold the caller up.
func waitLocalActive(baseURL string, timeout, interval time.Duration) error {
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(timeout)
	for {
		resp, err := client.Get(baseURL + "/v1/sys/health")
		if err == nil {
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable:
			default:
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the node did not become active within %s", timeout)
		}
		time.Sleep(interval)
	}
}

// lookupTokenPolicies asks the local server which policies token carries,
// through auth/token/lookup-self. A token the server does not recognise
// comes back as a vaultkv.ErrForbidden.
func lookupTokenPolicies(address, token string) ([]string, error) {
	v, err := connectLocal(address, token)
	if err != nil {
		return nil, err
	}
	info, err := v.Client().Client.TokenInfoSelf()
	if err != nil {
		return nil, err
	}
	return info.Policies, nil
}

// localPortScanStart is where automatic port selection begins scanning.
const localPortScanStart = 8201

// maxStartupWait bounds how long waitLocalReady waits for the launched
// server to report its listener up. The ceiling is generous because it is
// not the usual way out: a server that fails exits, and the exit is caught
// on the spot. The timeout only catches one that hangs without a word, and a
// loaded machine can make an honest startup look like that for longer than
// you would think. Package level (not local to waitLocalReady) so tests that
// need to tell a genuinely slow start from a fast readiness regression --
// both of which produce the same "begin listening" timeout message -- can
// measure against the same ceiling production code waits on.
const maxStartupWait = 30 * time.Second

// findCandidatePort returns the first port at or after start that accepts a
// loopback bind, probing with the same listen(2) the server child performs.
// The old dial probe called a port free when connecting to it failed, which
// TIME_WAIT remnants pass while the bind still fails. The probe listener
// closes before the server launches, so the answer is only advisory: the
// child's own bind failure is authoritative, and cmdLocal retries on it.
func findCandidatePort(start int) (int, error) {
	for port := start; port < 9999; port++ {
		if localPortFree(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free local port found between %d and 9998", start)
}

// findCandidateRaftPort is findCandidatePort for a raft vault, which also
// binds a cluster listener. With no explicit cluster port, the port above
// each candidate must be free as well. With one, the candidate must simply
// not be that port.
func findCandidateRaftPort(start, clusterPort int) (int, error) {
	for port := start; port < 9999; port++ {
		if port == clusterPort || !localPortFree(port) {
			continue
		}
		if clusterPort == 0 && !localPortFree(port+1) {
			continue
		}
		return port, nil
	}
	return 0, fmt.Errorf("no free pair of local ports found between %d and 9999", start)
}

// localPortFree reports whether a loopback bind on port succeeds right now.
func localPortFree(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// clusterPortInUseError explains a taken raft cluster port, naming where
// the port came from so the operator knows which option moves it.
func clusterPortInUseError(clusterPort int, explicit bool) error {
	if explicit {
		return fmt.Errorf("cluster port %d is already in use; choose another with --cluster-port", clusterPort)
	}
	return fmt.Errorf("cluster port %d is already in use (it defaults to --port plus one); choose another with --cluster-port or --port", clusterPort)
}

// localServer is one launched attempt at running the engine.
type localServer struct {
	cmd     *exec.Cmd
	echan   chan error
	output  *lockedBuffer
	cfgFile string
}

// launchLocalServer renders the config, writes it to a temp file, and starts
// the engine on it. The returned echan is buffered so the exit of a server
// nobody is currently waiting on does not strand the reaper goroutine.
func launchLocalServer(engine Engine, params localConfigParams) (*localServer, error) {
	configBody, err := buildLocalConfig(params)
	if err != nil {
		return nil, err
	}

	f, err := os.CreateTemp("", "kazoo")
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(configBody); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("Unable to write the %s config: %w", engine.Title(), err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("Unable to write the %s config: %w", engine.Title(), err)
	}

	// Capture the server's output so a bad config (which safe deliberately
	// does not validate) is reported instead of surfacing as a startup
	// timeout. Config-parse errors go to stdout, so capture both streams.
	// Pointing Stdout and Stderr at the same writer is the documented way
	// to avoid an interleaving race (os/exec serializes the writes).
	var output lockedBuffer
	echan := make(chan error, 1)
	// #nosec G204 - engine.Binary() is a PATH lookup of a known name, and
	// f.Name() is a temp file we created
	cmd := exec.Command(engine.Binary(), "server", "-config", f.Name())
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("failed to start %s server: %w", engine.Title(), err)
	}
	go func() {
		echan <- cmd.Wait()
	}()
	return &localServer{cmd: cmd, echan: echan, output: &output, cfgFile: f.Name()}, nil
}

// waitLocalReady polls until the launched server answers on its port. It
// returns nil on readiness, and otherwise the reason: the server's own exit,
// in its own words, or a timeout.
//
// An answer on the port is not readiness by itself. If the child lost the
// bind race, whatever won it answers there instead -- and treating that
// stranger as ready is how a safe once fed Init to a vault it never started.
// The child's own account of a bind failure closes most of that hole but
// arrives asynchronously: a stranger who already holds the port answers the
// first probe before the child has even tried to bind. So readiness demands
// positive proof of ownership -- the child's startup banner, which both
// Vault and OpenBao print only after their listen(2) succeeded -- plus an
// answer on the port. The probe carries its own short timeout so a holder
// that accepts and never speaks HTTP cannot stall the poll.
func waitLocalReady(engine Engine, address string, srv *localServer) error {
	const betweenChecksWait = 250 * time.Millisecond
	// Bounds how long we wait for a child that has already reported its own
	// bind failure to actually exit. Both installed engines do so
	// immediately; this is only for a wedged one -- e.g. a hung shutdown --
	// that would otherwise block the poll forever, with SIGINT already
	// ignored so nothing at the terminal lets safe out of it either.
	const bindFailureExitWait = 5 * time.Second
	probe := &http.Client{Timeout: time.Second}
	begin := time.Now()
	var lastErr error
	for {
		// If the server exited before becoming ready (most often a rejected
		// config), report its own error rather than waiting out the timeout.
		select {
		case waitErr := <-srv.echan:
			return fmt.Errorf("%s exited before it became ready: %s", engine.Title(), engineStartupError(srv.output.String(), waitErr))
		default:
		}

		// The child's word outranks anything the port says: once it reports
		// the bind failed, whoever answers there is a stranger. Reap the
		// child and report its own account.
		if isAddrInUse(srv.output.String()) {
			select {
			case waitErr := <-srv.echan:
				return fmt.Errorf("%s exited before it became ready: %s", engine.Title(), engineStartupError(srv.output.String(), waitErr))
			case <-time.After(bindFailureExitWait):
				// It reported the bind failure but did not leave. Do not
				// wait out that promise forever -- reap it ourselves and say
				// so plainly, rather than pretend this was the ordinary case
				// above.
				killErr := srv.cmd.Process.Kill()
				if killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
					return fmt.Errorf("%s reported its listener address was already in use and did not exit within %s; killing it also failed: %s", engine.Title(), bindFailureExitWait, killErr)
				}
				return fmt.Errorf("%s reported its listener address was already in use and did not exit within %s; it has been killed", engine.Title(), bindFailureExitWait)
			}
		}

		if strings.Contains(srv.output.String(), "server started!") {
			resp, err := probe.Get(localVaultURL(address) + "/v1/sys/seal-status")
			if err == nil {
				_ = resp.Body.Close()
				return nil
			}
			lastErr = err
		}

		if time.Since(begin) > maxStartupWait {
			reason := "it never reported its listener up"
			if lastErr != nil {
				reason = lastErr.Error()
			}
			if msg := strings.TrimSpace(srv.output.String()); msg != "" {
				return fmt.Errorf("Timed out waiting for %s to begin listening: %s\n%s", engine.Title(), reason, msg)
			}
			return fmt.Errorf("Timed out waiting for %s to begin listening: %s", engine.Title(), reason)
		}

		time.Sleep(betweenChecksWait)
	}
}

// hintStrongboxOff tells the operator, once and to stderr only, that a
// seal/unseal/status command checked only the one address it was given --
// not the rest of a Strongbox-fronted cluster -- because the target does not
// carry strongbox: true. It never blocks and never changes what the command
// itself returns.
func hintStrongboxOff() {
	_, _ = fmt.Fprintf(os.Stderr, "@Y{Strongbox is off for this target: only the targeted address was checked, not the whole cluster. Enable it with} @C{--strongbox}@Y{ on} @C{safe target}@Y{.}\n")
}

// restoreTarget removes name from ~/.saferc and restores previous as current
// if name was current -- provided the entry there still names this process's
// own server, matched by url. Two `safe local` runs can collide on a name
// faster than either can register (see the collision check inside cmdLocal's
// registration below); a teardown that deleted unconditionally would erase
// the survivor's target and the root token stored on it. It is shared by
// cmdLocal's normal shutdown and by die(), so a startup failure after
// registration leaves ~/.saferc exactly as clean as a normal exit does.
func restoreTarget(name, previous, url string) error {
	return rc.Update(func(c *rc.Config) error {
		if existing, found := c.Vaults[name]; found && existing.URL != url {
			return nil
		}
		if c.Current == name {
			c.Current = ""
			if _, found, _ := c.Find(previous); found {
				c.Current = previous
			}
		}
		delete(c.Vaults, name)
		return nil
	})
}

func (c *CLI) cmdLocal(command string, args ...string) error {
	opt := c.opt

	chosen := 0
	for _, set := range []bool{opt.Local.Memory, opt.Local.File != "", opt.Local.Raft != ""} {
		if set {
			chosen++
		}
	}
	if chosen == 0 {
		return fmt.Errorf("Please specify one of --memory, --file <path>, or --raft <path>")
	}
	if chosen > 1 {
		return fmt.Errorf("Please specify only one of --memory, --file <path>, or --raft <path>")
	}
	if opt.Local.ClusterPort != 0 {
		if opt.Local.Raft == "" {
			return fmt.Errorf("--cluster-port applies only to --raft storage")
		}
		if opt.Local.ClusterPort < 1 || opt.Local.ClusterPort > 65535 {
			return fmt.Errorf("--cluster-port %d is not a valid port", opt.Local.ClusterPort)
		}
		if opt.Local.ClusterPort == opt.Local.Port {
			return fmt.Errorf("--cluster-port %d must differ from --port", opt.Local.ClusterPort)
		}
	}
	if opt.Local.RootTokenFile != "" && opt.Local.Memory {
		return fmt.Errorf("--root-token-file reopens an existing vault, so it does not apply to --memory")
	}

	engine, err := selectEngine(opt.Local.Engine)
	if err != nil {
		return fmt.Errorf("@R{%s}", err)
	}

	autoScan := opt.Local.Port == 0
	port := opt.Local.Port
	if autoScan {
		if opt.Local.Raft != "" {
			port, err = findCandidateRaftPort(localPortScanStart, opt.Local.ClusterPort)
		} else {
			port, err = findCandidatePort(localPortScanStart)
		}
		if err != nil {
			return err
		}
	}

	// A TLS-enabling override cannot be auto-targeted: the probe and the
	// client cmdLocal builds for its own server speak plain HTTP only, so
	// there is no scheme to guess and no cert to trust. Refuse before
	// anything is spawned rather than fail confusingly mid-startup.
	if _, tlsEnabled, addrErr := effectiveListenerAddress(port, opt.Local.Listener); addrErr != nil {
		return addrErr
	} else if tlsEnabled {
		return fmt.Errorf("--listener may not enable TLS for `safe local`: the automatically-managed listener speaks plain HTTP only (leave tls_disable at its default)")
	}

	keys := make([]string, 0)
	savedToken := ""
	if !opt.Local.Memory {
		opt.Local.File = filepath.ToSlash(opt.Local.File)
		opt.Local.Raft = filepath.ToSlash(opt.Local.Raft)
		// Decide before ensureRaftDir: creating the directory must not make
		// a brand-new raft vault look initialized.
		initialized := localDataInitialized(opt.Local.File, opt.Local.Raft)
		if opt.Local.RootTokenFile != "" {
			// A caller handing over a root token expects a vault to reopen.
			// Initializing a new one instead would mint a different token
			// and leave the caller's file pointing at nothing.
			if !initialized {
				return fmt.Errorf("--root-token-file reopens an existing vault, but %s is not initialized", cmp.Or(opt.Local.File, opt.Local.Raft))
			}
			// Read the token before the unseal key, so a bad file fails
			// without consuming the key from stdin.
			savedToken, err = readRootTokenFile(opt.Local.RootTokenFile, os.Stderr)
			if err != nil {
				return err
			}
		}
		if initialized {
			key, err := pr("Unseal Key", false, true)
			if err != nil {
				return err
			}
			keys = append(keys, key)
		}
		if opt.Local.Raft != "" {
			if err := ensureRaftDir(opt.Local.Raft); err != nil {
				return err
			}
		}
	}

	signal.Ignore(syscall.SIGINT)
	// A pane running `safe local ... 2>&1 | tee log` loses tee to the same
	// hangup that ends safe. Left at its default, SIGPIPE would kill safe on
	// the first line of its teardown and orphan the engine. Ignored, the
	// write fails quietly and the teardown carries on.
	signal.Ignore(syscall.SIGPIPE)

	var srv *localServer
	var name, previous, registeredURL string
	die := func(err error) {
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "@R{!! %s}\n", err)
		}
		_, _ = fmt.Fprintf(os.Stderr, "@Y{shutting down %s...}\n", engine.Title())
		if srv != nil {
			// On the startup path the wait goroutine has usually reaped the
			// process already; that is a clean shutdown, not a kill failure.
			if err := srv.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				_, _ = fmt.Fprintf(os.Stderr, "@R{NOTE: Unable to terminate the %s process.}\n", engine.Title())
				_, _ = fmt.Fprintf(os.Stderr, "@R{      You may have some environmental cleanup to do.}\n")
				_, _ = fmt.Fprintf(os.Stderr, "@R{      Apologies.}\n")
			}
			_ = os.Remove(srv.cfgFile)
		}
		if registeredURL != "" {
			// A die() after registration must leave ~/.saferc exactly as a
			// normal exit would: the temporary target gone, and whatever the
			// operator had selected before restored as current.
			if err := restoreTarget(name, previous, registeredURL); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "@R{!! Unable to remove '%s' from ~/.saferc: %s}\n", name, err)
				_, _ = fmt.Fprintf(os.Stderr, "@R{!! Remove it by hand with} @C{safe targets delete %s}\n", name)
			}
		}
		rc.Cleanup()
		os.Exit(1)
	}

	// SIGTERM and SIGQUIT must reach this same teardown -- Signals() would
	// otherwise restore the terminal and exit bare, leaving the child engine,
	// its temp config, and the registered target all behind. SIGINT stays
	// ignored above: a terminal delivers it to the whole foreground process
	// group, so the child sees it too and its own exit drives the normal
	// shutdown path below.
	setSignalTeardown(func(os.Signal) { die(nil) })
	defer setSignalTeardown(nil)

	// rc.Read(), not rc.Apply(""): cmdLocal only needs the parsed config, not
	// Apply's environment side effects. The configured target is not the
	// server started here, so its address, token, and CA certificates have
	// no business in this environment.
	cfg, err := rc.Read()
	if err != nil {
		return err
	}
	name = opt.Local.As
	if name == "" {
		name = RandomName()
		var n int
		for n = 15; n > 0; n-- {
			if existing, _ := cfg.Vault(name); existing == nil {
				break
			}
			name = RandomName()
		}
		if n == 0 {
			die(fmt.Errorf("I was unable to come up with a cool name for your local %s server.  Please try naming it with --as", engine.Title()))
		}
	} else {
		if existing, _ := cfg.Vault(name); existing != nil {
			die(fmt.Errorf("You already have '%s' as a Vault target", name))
		}
	}
	previous = cfg.Current

	// Launch, retrying on the one failure that is safe to retry: the child's
	// own report that the port was taken. The bind probe above narrows the
	// race but cannot close it -- only the server's listen(2) is
	// authoritative. A losing attempt exits immediately, so a retry costs
	// milliseconds.
	var address string
	const maxPortAttempts = 10
	for attempt := 1; ; attempt++ {
		address, _, err = effectiveListenerAddress(port, opt.Local.Listener)
		if err != nil {
			return err
		}

		// The engine does not fail when its cluster port is taken: a single
		// raft node carries on without a cluster listener and says so only
		// in its own log. So the bind probe here is the only check there
		// is. An automatically chosen pair moves on to the next one; a port
		// the operator named is an error.
		if opt.Local.Raft != "" {
			if clusterPort := localClusterPort(port, opt.Local.ClusterPort); !localPortFree(clusterPort) {
				if autoScan && opt.Local.ClusterPort == 0 && attempt < maxPortAttempts {
					port, err = findCandidateRaftPort(port+1, 0)
					if err != nil {
						die(err)
					}
					continue
				}
				if srv == nil {
					return clusterPortInUseError(clusterPort, opt.Local.ClusterPort != 0)
				}
				die(clusterPortInUseError(clusterPort, opt.Local.ClusterPort != 0))
			}
		}

		srv, err = launchLocalServer(engine, localConfigParams{
			port:        port,
			clusterPort: opt.Local.ClusterPort,
			memory:      opt.Local.Memory,
			filePath:    opt.Local.File,
			raftPath:    opt.Local.Raft,
			engineName:  engine.Name(),
			global:      opt.Local.Config,
			listener:    opt.Local.Listener,
		})
		if err != nil {
			return err
		}

		startupErr := waitLocalReady(engine, address, srv)
		if startupErr == nil {
			break
		}

		if isAddrInUse(srv.output.String()) {
			_ = os.Remove(srv.cfgFile)
			if !autoScan {
				// An explicit --port is a decision, not a preference:
				// diagnose it accurately and let the operator make the
				// next one.
				die(fmt.Errorf("port %d is already in use; choose another with --port, or omit --port to let safe pick one", port))
			}
			if attempt < maxPortAttempts {
				if opt.Local.Raft != "" {
					port, err = findCandidateRaftPort(port+1, opt.Local.ClusterPort)
				} else {
					port, err = findCandidatePort(port + 1)
				}
				if err != nil {
					die(err)
				}
				continue
			}
			die(fmt.Errorf("no free port found for %s after %d attempts (last tried %d)", engine.Title(), maxPortAttempts, port))
		}
		die(startupErr)
	}

	v, err := connectLocal(address, "")
	if err != nil {
		die(fmt.Errorf("Unable to build a client for the local %s server: %w", engine.Title(), err))
	}

	// Registered only now that the server is up on an address that is final:
	// a failed or retried launch must not leave a target pointing at nothing.
	// The collision check runs inside this same locked mutation, not against
	// the snapshot read above: two concurrent `safe local` runs landing on
	// the same name -- an explicit --as twice, or a rare RandomName()
	// collision -- must not let the second overwrite the first's entry and
	// its root token.
	if err := rc.Update(func(c *rc.Config) error {
		if _, found := c.Vaults[name]; found {
			return fmt.Errorf("You already have '%s' as a Vault target", name)
		}
		entry := rc.Vault{
			URL:        localVaultURL(address),
			SkipVerify: false,
		}
		if opt.Local.KeepCurrent {
			return c.AddTarget(name, entry)
		}
		return c.SetTarget(name, entry)
	}); err != nil {
		// Nothing irreversible has happened yet: kill the server rather
		// than leave one running that no config file points at.
		die(err)
	}
	registeredURL = localVaultURL(address)
	// Outputs of the decision just made, for anything spawned from here on.
	// Never read back as inputs: the client above was built from the
	// address directly.
	_ = os.Setenv("VAULT_ADDR", localVaultURL(address))

	showSealKey := func(key string) {
		_, _ = fmt.Fprintf(os.Stderr, "Your %s Seal Key is @M{%s}\n", engine.Title(), key)
	}
	sealKeyShown := false

	token := ""
	if len(keys) == 0 {
		var hold *signalHold
		if !opt.Local.Memory {
			hold = holdSignals(initUncertain, initWait)
		}
		keys, token, err = v.Init(1, 1)
		if err != nil {
			die(fmt.Errorf("Unable to initialize the new (temporary) %s server: %w", engine.Title(), err))
		}
		if !opt.Local.Memory {
			// This storage outlives the server, and only this key opens it
			// again. Any step below can end safe, so the key is shown now,
			// and --quiet does not apply to it.
			showSealKey(keys[0])
			sealKeyShown = true
		}
		if hold.release() != nil {
			die(nil)
		}
	}

	if err = v.Unseal(keys); err != nil {
		die(fmt.Errorf("Unable to unseal the new (temporary) %s server: %w", engine.Title(), err))
	}
	if opt.Local.Raft != "" {
		if err = waitLocalActive(localVaultURL(address), 30*time.Second, 250*time.Millisecond); err != nil {
			die(fmt.Errorf("Raft storage did not elect a leader after unseal: %w", err))
		}
	}
	if savedToken != "" {
		// The caller already holds the root token, so sys/generate-root is
		// never called. OpenBao disables that API by default, and Vault
		// would mint a second root token nobody asked for. The token is
		// checked against the engine instead, and the two refusals below
		// are worded for callers that match on them.
		policies, err := lookupTokenPolicies(address, savedToken)
		if err != nil {
			if vaultkv.IsForbidden(err) {
				die(fmt.Errorf("The root token in %s was rejected by %s", opt.Local.RootTokenFile, engine.Title()))
			}
			die(fmt.Errorf("Unable to check the root token in %s: %w", opt.Local.RootTokenFile, err))
		}
		if !slices.Contains(policies, "root") {
			die(fmt.Errorf("The root token in %s is not a root token", opt.Local.RootTokenFile))
		}
		token = savedToken
	} else {
		token, err = resolveRootToken(token, func() (string, error) {
			return v.NewRootToken(keys)
		})
		if err != nil {
			die(rootTokenGenerationError(engine, err))
		}
	}

	_ = os.Setenv("VAULT_TOKEN", token)
	// SetTokenFor, not SetToken: SetToken stores against whatever target is
	// current in the state just read, which under concurrency can be some
	// other process's vault. The token belongs to the server started here.
	if err := rc.Update(func(c *rc.Config) error {
		return c.SetTokenFor(name, token)
	}); err != nil {
		// The server is initialized and unsealed; aborting now would destroy
		// it (unrecoverably, for --memory). Hand the operator what they need
		// to reach it instead. The token going to stderr is deliberate: this
		// flow already prints the seal key, and the server is loopback-only.
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! Unable to save the root token in ~/.saferc: %s}\n", err)
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! The %s server at} @C{%s} @R{is still running.}\n", engine.Title(), localVaultURL(address))
		if savedToken != "" {
			// The caller already has the token; there is no need to echo it.
			_, _ = fmt.Fprintf(os.Stderr, "@R{!! Its root token is in} @C{%s}\n", opt.Local.RootTokenFile)
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "@R{!! Its root token is} @M{%s}\n", token)
		}
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! To reach it:} @C{safe target %s %s && safe auth token}\n", name, localVaultURL(address))
	}
	v, err = connectLocal(address, token)
	if err != nil {
		die(fmt.Errorf("Unable to build a client for the local %s server: %w", engine.Title(), err))
	}

	exists, err := v.MountExists("secret")
	if err != nil {
		die(fmt.Errorf("Could not list mounts: %w", err))
	}

	if !exists {
		err := v.AddMount("secret", 2)
		if err != nil {
			die(fmt.Errorf("Could not add `secret' mount: %w", err))
		}
		_, _ = fmt.Printf("safe has mounted the @C{secret} backend\n\n")
	}

	s := vault.NewSecret()
	_ = s.Set("knock", "knock", false)
	_ = v.Write("secret/handshake", s)

	if !opt.Quiet {
		if opt.Local.KeepCurrent {
			_, _ = fmt.Fprintf(os.Stderr, "Registered the temporary target @Y{%s} at @C{%s}; it is not selected, and your current target is unchanged\n", name, localVaultURL(address))
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "Now targeting (temporary) @Y{%s} at @C{%s}\n", name, localVaultURL(address))
		}
		if opt.Local.Memory {
			_, _ = fmt.Fprintf(os.Stderr, "@R{This %s server is MEMORY-BACKED!}\n", engine.Title())
			_, _ = fmt.Fprintf(os.Stderr, "If you want to @Y{retain your secrets} be sure to @C{safe export}.\n")
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "Storing data (encrypted) in @G{%s}\n", cmp.Or(opt.Local.File, opt.Local.Raft))
			if !sealKeyShown {
				showSealKey(keys[0])
			}
		}
		_, _ = fmt.Fprintf(os.Stderr, "Ctrl-C to shut down the %s server\n", engine.Title())
	}

	err = <-srv.echan
	_ = os.Remove(srv.cfgFile)
	_, _ = fmt.Fprintf(os.Stderr, "%s terminated normally, cleaning up...\n", engine.Title())
	if updateErr := restoreTarget(name, previous, registeredURL); updateErr != nil {
		// The server is already gone; the config entry is now stale. Say
		// so, but let the server's own exit status be what is returned.
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! Unable to remove '%s' from ~/.saferc: %s}\n", name, updateErr)
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! Remove it by hand with} @C{safe targets delete %s}\n", name)
	}
	return err
}

// initUncertain warns the operator when the Vault was asked to initialize and
// its answer, which holds the unseal keys and the root token, did not arrive.
const initUncertain = "The Vault may have been initialized. If it was, nobody has its unseal keys, and it has to be set up again with empty storage."

// initWait returns how long initializing a Vault can take. A request that fails
// can take another one to find out why.
func initWait() time.Duration {
	return 2*vault.RequestTimeout + 5*time.Second
}

func (c *CLI) cmdInit(command string, args ...string) error {
	opt := c.opt

	cfg, err := rc.Apply(opt.UseTarget)
	if err != nil {
		return err
	}
	tgt, err := cfg.Vault(opt.UseTarget)
	if err != nil {
		return err
	}
	v := connect(false)

	if opt.Init.NKeys == 0 {
		opt.Init.NKeys = 5
	}
	if opt.Init.Threshold == 0 {
		if opt.Init.NKeys > 3 {
			opt.Init.Threshold = opt.Init.NKeys - 2
		} else {
			opt.Init.Threshold = opt.Init.NKeys
		}
	}

	if opt.Init.Single {
		opt.Init.NKeys = 1
		opt.Init.Threshold = 1
	}

	/* initialize the vault */
	hold := holdSignals(initUncertain, initWait)
	defer hold.release()
	keys, token, err := v.Init(opt.Init.NKeys, opt.Init.Threshold)
	if err != nil {
		if hold.release() != nil && vaultkv.IsTransport(err) {
			return fmt.Errorf("%w\n%s", err, initUncertain)
		}
		return err
	}

	// Vault gives these out once, and the steps below can end the process:
	// connect does when it fails. So they are shown before anything else.
	/* be nice to the machines and machine-like intelligences */
	if opt.Init.JSON {
		out := struct {
			Keys  []string `json:"seal_keys"`
			Token string   `json:"root_token"`
		}{
			Keys:  keys,
			Token: token,
		}

		b, err := json.MarshalIndent(&out, "", "  ")
		if err != nil {
			return err
		}
		_, _ = fmt.Printf("%s\n", string(b))
	} else {
		for i, key := range keys {
			_, _ = fmt.Printf("Unseal Key #%d: @G{%s}\n", i+1, key)
		}
		_, _ = fmt.Printf("Initial Root Token: @M{%s}\n", token)
		_, _ = fmt.Printf("\n")
		if opt.Init.NKeys == 1 {
			_, _ = fmt.Printf("Vault initialized with a single key. Please securely distribute it.\n")
			_, _ = fmt.Printf("When the Vault is re-sealed, restarted, or stopped, you must provide\n")
			_, _ = fmt.Printf("this key to unseal it again.\n")
			_, _ = fmt.Printf("\n")
			_, _ = fmt.Printf("Vault does not store the master key. Without the above unseal key,\n")
			_, _ = fmt.Printf("your Vault will remain permanently sealed.\n")

		} else if opt.Init.NKeys == opt.Init.Threshold {
			_, _ = fmt.Printf("Vault initialized with %d keys. Please securely distribute the\n", opt.Init.NKeys)
			_, _ = fmt.Printf("above keys. When the Vault is re-sealed, restarted, or stopped,\n")
			_, _ = fmt.Printf("you must provide all of these keys to unseal it again.\n")
			_, _ = fmt.Printf("\n")
			_, _ = fmt.Printf("Vault does not store the master key. Without all %d of the keys,\n", opt.Init.Threshold)
			_, _ = fmt.Printf("your Vault will remain permanently sealed.\n")

		} else {
			_, _ = fmt.Printf("Vault initialized with %d keys and a key threshold of %d. Please\n", opt.Init.NKeys, opt.Init.Threshold)
			_, _ = fmt.Printf("securely distribute the above keys. When the Vault is re-sealed,\n")
			_, _ = fmt.Printf("restarted, or stopped, you must provide at least %d of these keys\n", opt.Init.Threshold)
			_, _ = fmt.Printf("to unseal it again.\n")
			_, _ = fmt.Printf("\n")
			_, _ = fmt.Printf("Vault does not store the master key. Without at least %d keys,\n", opt.Init.Threshold)
			_, _ = fmt.Printf("your Vault will remain permanently sealed.\n")
		}

		_, _ = fmt.Printf("\n")
	}

	if sig := hold.release(); sig != nil {
		return fmt.Errorf("interrupted by a signal (%s) after the Vault was initialized: its unseal keys and root token were shown, but it is still sealed, and safe did not save the token", sig)
	}

	if token == "" {
		return fmt.Errorf("initialization error: token was nil")
	}

	/* auth with the new root token, transparently */
	//The token belongs to the Vault that was just initialized, which -T may
	// have named rather than the current target.
	target := cfg.Current
	if opt.UseTarget != "" {
		target = opt.UseTarget
	}
	_ = os.Setenv("VAULT_TOKEN", token)
	v = connect(true)

	// Persisting the token is best-effort from here on: Vault has already
	// handed out the unseal keys and root token above, exactly once, and a
	// config-write failure -- most commonly no target selected at all, the
	// documented VAULT_ADDR-only workflow -- must never be what decides
	// whether the operator sees them, or the Vault they just initialized
	// goes permanently sealed for want of a ~/.saferc entry.
	if err := rc.Update(func(c *rc.Config) error {
		return c.SetTokenFor(target, token)
	}); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! Unable to save the root token in ~/.saferc: %s}\n", err)
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! You are still authenticated to it for this session.}\n")
	}

	if !opt.Init.Sealed {
		addrs := []string{}
		gotStrongbox := false
		if usesStrongbox(tgt) {
			if st, err := v.Strongbox(); err == nil {
				gotStrongbox = true
				for addr := range st {
					addrs = append(addrs, addr)
				}
			}
		}
		if !gotStrongbox {
			addrs = append(addrs, v.Client().Client.VaultURL.String())
		}

		for _, addr := range addrs {
			if err := v.SetURL(addr); err != nil {
				return fmt.Errorf("invalid vault address %s: %w", addr, err)
			}
			if err := v.Unseal(keys); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "!!! unable to unseal newly-initialized vault (at %s): %s\n", addr, err)
			}
		}

		//Make a best attempt to wait until Vault has figured out which node should be the master.
		// This doesn't error out if no master comes forward, as there may be a cluster but no
		// Strongbox. In that case, it may error later, but we've done what we can.
		const maxAttempts = 5
		const waitInterval = 500 * time.Millisecond
		var currentAttempt int
	waitMaster:
		for currentAttempt < maxAttempts {
			for _, addr := range addrs {
				if err := v.SetURL(addr); err != nil {
					return fmt.Errorf("invalid vault address %s: %w", addr, err)
				}
				if err := v.Client().Client.Health(false); err == nil {
					break waitMaster
				}
			}
			currentAttempt++
			time.Sleep(waitInterval)
		}

		if !opt.Init.NoMount {
			exists, err := v.MountExists("secret")
			if err != nil {
				return fmt.Errorf("Could not list mounts: %w", err)
			}

			if !exists {
				err := v.AddMount("secret", 2)
				if err != nil {
					return fmt.Errorf("Could not add `secret' mount: %w", err)
				}

				if !opt.Init.JSON {
					_, _ = fmt.Printf("safe has mounted the @C{secret} backend\n")
				}
			}
		}

		/* write secret/handshake, just for fun */
		s := vault.NewSecret()
		_ = s.Set("knock", "knock", false)
		_ = v.Write("secret/handshake", s)

		if !opt.Init.JSON {
			_, _ = fmt.Printf("safe has unsealed the Vault for you, and written a test value\n")
			_, _ = fmt.Printf("at @C{secret/handshake}.\n\n")
		}

		/* write seal keys to the vault */
		if opt.Init.Persist {
			if err := v.SaveSealKeys(keys); err != nil {
				return fmt.Errorf("failed to save seal keys: %w", err)
			}
			if !opt.Init.JSON {
				_, _ = fmt.Printf("safe has written the unseal keys at @C{secret/vault/seal/keys}\n")
			}
		}
	} else {
		if !opt.Init.JSON {
			_, _ = fmt.Printf("Your Vault has been left sealed.\n")
		}
	}

	if !opt.Init.JSON {
		_, _ = fmt.Printf("\n")
		_, _ = fmt.Printf("You have been automatically authenticated to the Vault with the\n")
		_, _ = fmt.Printf("initial root token.  Be safe out there!\n")
		_, _ = fmt.Printf("\n")
	}

	return nil
}

func (c *CLI) cmdUnseal(command string, args ...string) error {
	opt := c.opt

	cfg, err := rc.Apply(opt.UseTarget)
	if err != nil {
		return err
	}
	tgt, err := cfg.Vault(opt.UseTarget)
	if err != nil {
		return err
	}
	v := connect(false)

	var addrs []string
	if usesStrongbox(tgt) {
		st, err := v.Strongbox()
		if err != nil {
			return fmt.Errorf("%w; are you targeting a `safe' installation?", err)
		}

		for addr, state := range st {
			if state == "sealed" {
				addrs = append(addrs, addr)
			}
		}
	} else {
		hintStrongboxOff()
		isSealed, err := v.Sealed()
		if err != nil {
			return err
		}

		if isSealed {
			addrs = append(addrs, targetAddress())
		}
	}

	if len(addrs) == 0 {
		_, _ = fmt.Printf("@C{all vaults are already unsealed!}\n")
		return nil
	}

	// Every node wants the same number of keys, so the first one that answers
	// will do. One that does not is no reason to leave the others sealed.
	var nkeys int
	var errs []error
	for _, addr := range addrs {
		if nkeys, err = unsealThreshold(v, addr); err == nil {
			break
		}
		errs = append(errs, err)
	}
	if err != nil {
		return errors.Join(errs...)
	}

	_, _ = fmt.Printf("You need %d key(s) to unseal the vaults.\n\n", nkeys)
	keys := make([]string, nkeys)

	for i := range nkeys {
		key, err := pr(fmt.Sprintf("Key #%d", i+1), false, true)
		if err != nil {
			return err
		}
		keys[i] = key
	}

	errs = nil
	for _, addr := range addrs {
		_, _ = fmt.Printf("unsealing @G{%s}...\n", addr)
		err := v.SetURL(addr)
		if err == nil {
			err = v.Unseal(keys)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("could not unseal %s: %w", addr, err))
		}
	}

	return errors.Join(errs...)
}

// unsealThreshold returns how many keys it takes to unseal the Vault at addr.
func unsealThreshold(v *vault.Vault, addr string) (int, error) {
	if err := v.SetURL(addr); err != nil {
		return 0, fmt.Errorf("could not unseal %s: %w", addr, err)
	}
	// A Vault that was never initialized counts as sealed, but it has no keys
	// to ask for. Any other health error is left to the call below.
	if vaultkv.IsUninitialized(v.Client().Client.Health(true)) {
		return 0, fmt.Errorf("the Vault at %s is not initialized; run `safe init' to initialize it", addr)
	}
	nkeys, err := v.SealKeys()
	if err != nil {
		return 0, fmt.Errorf("could not unseal %s: %w", addr, err)
	}
	return nkeys, nil
}

func (c *CLI) cmdSeal(command string, args ...string) error {
	opt := c.opt

	cfg, err := rc.Apply(opt.UseTarget)
	if err != nil {
		return err
	}
	tgt, err := cfg.Vault(opt.UseTarget)
	if err != nil {
		return err
	}
	v := connect(true)

	var toSeal []string
	if usesStrongbox(tgt) {
		st, err := v.Strongbox()
		if err != nil {
			return fmt.Errorf("%w; are you targeting a `safe' installation?", err)
		}

		for addr, state := range st {
			if state == "unsealed" {
				toSeal = append(toSeal, addr)
			}
		}
	} else {
		hintStrongboxOff()
		isSealed, err := v.Sealed()
		if err != nil {
			return err
		}
		if !isSealed {
			toSeal = append(toSeal, targetAddress())
		}
	}

	if len(toSeal) == 0 {
		_, _ = fmt.Printf("@C{all vaults are already sealed!}\n")
	}

	consecutiveFailures := 0
	const maxFailures = 10
	const attemptInterval = 500 * time.Millisecond

	for len(toSeal) > 0 {
		for i, addr := range toSeal {
			if err := v.SetURL(addr); err != nil {
				return err
			}
			err := v.Client().Client.Health(false)
			if err != nil {
				if vaultkv.IsErrStandby(err) {
					continue
				}

				return err
			}

			sealed, err := v.Seal()
			if err != nil {
				return err
			}

			if sealed {
				_, _ = fmt.Printf("sealed @G{%s}...\n", addr)
				//Remove sealed Vault from list
				toSeal[i], toSeal[len(toSeal)-1] = toSeal[len(toSeal)-1], toSeal[i]
				toSeal = toSeal[:len(toSeal)-1]
				consecutiveFailures = 0
				break
			}
		}
		if len(toSeal) > 0 {
			consecutiveFailures++
			if consecutiveFailures == maxFailures {
				return fmt.Errorf("timed out waiting for leader election")
			}
			time.Sleep(attemptInterval)
		}
	}

	return nil
}

func (c *CLI) cmdVault(command string, args ...string) error {
	opt := c.opt

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}

	if opt.SkipIfExists {
		_, _ = fmt.Fprintf(os.Stderr, "@C{--no-clobber} @Y{specified, but is ignored for} @C{safe vault}\n")
	}

	proxy, err := vault.NewProxyRouter()
	if err != nil {
		return err
	}

	// OpenBao kept Vault's command surface when it forked, so the same
	// arguments pass through unchanged to whichever engine is resolved.
	// There is no --engine flag here (every argument belongs to the engine),
	// so the preference comes from SAFE_ENGINE or auto-detection.
	engine, err := selectEngine("")
	if err != nil {
		return fmt.Errorf("@R{%s}", err)
	}

	cmd := exec.Command(engine.Binary(), args...) // #nosec G204,G702 -- passthrough to the engine binary with user-supplied args is the intended behavior
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	//If the command is vault status, we don't want to expose the VAULT_NAMESPACE envvar
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			if arg == "status" {
				_ = os.Unsetenv("VAULT_NAMESPACE")
			}
			break
		}
	}
	cmd.Env = os.Environ()

	//Make sure we don't accidentally specify a http_proxy and a HTTP_PROXY
	for i := range cmd.Env {
		parts := strings.Split(cmd.Env[i], "=")
		if len(parts) < 2 {
			continue
		}
		if parts[0] == "http_proxy" || parts[0] == "https_proxy" || parts[0] == "no_proxy" {
			cmd.Env[i] = strings.ToUpper(parts[0]) + "=" + strings.Join(parts[1:], "=")
		}
	}

	if proxy.ProxyConf.HTTPProxy != "" {
		cmd.Env = append(cmd.Env, "HTTP_PROXY="+proxy.ProxyConf.HTTPProxy)
	}

	if proxy.ProxyConf.HTTPSProxy != "" {
		cmd.Env = append(cmd.Env, "HTTPS_PROXY="+proxy.ProxyConf.HTTPSProxy)
	}

	if proxy.ProxyConf.NoProxy != "" {
		cmd.Env = append(cmd.Env, "NO_PROXY="+proxy.ProxyConf.NoProxy)
	}

	err = cmd.Run()
	if err != nil {
		return err
	}
	return nil
}

func (c *CLI) cmdRekey(command string, args ...string) error {
	opt := c.opt

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}

	unsealKeys := 5 // default to 5
	var gpgKeys []string
	if len(opt.Rekey.GPG) > 0 {
		unsealKeys = len(opt.Rekey.GPG)
		for _, email := range opt.Rekey.GPG {
			output, err := exec.Command("gpg", "--export", email).Output() // #nosec G204 - GPG email arguments are user-provided but not shell-interpreted
			if err != nil {
				return fmt.Errorf("Failed to retrieve GPG key for %s from local keyring: %s", email, err.Error())
			}

			// gpg --export returns 0, with no stdout if the key wasn't found, so handle that
			if len(output) == 0 {
				return fmt.Errorf("No GPG key found for %s in the local keyring", email)
			}
			gpgKeys = append(gpgKeys, base64.StdEncoding.EncodeToString(output))
		}
	}

	// if specified, --unseal-keys takes priority, then the number of --gpg-keys, and a default of 5
	if opt.Rekey.NKeys != 0 {
		unsealKeys = opt.Rekey.NKeys
	}
	if len(opt.Rekey.GPG) > 0 && unsealKeys != len(opt.Rekey.GPG) {
		return fmt.Errorf("Both --gpg and --keys were specified, and their counts did not match.")
	}

	// if --threshold isn't specified, use a default (unless default is > the number of keys
	if opt.Rekey.Threshold == 0 {
		opt.Rekey.Threshold = 3
		if opt.Rekey.Threshold > unsealKeys {
			opt.Rekey.Threshold = unsealKeys
		}
	}
	if opt.Rekey.Threshold > unsealKeys {
		return fmt.Errorf("You specified only %d unseal keys, but are requiring %d keys to unseal vault. This is bad.", unsealKeys, opt.Rekey.Threshold)
	}
	if opt.Rekey.Threshold < 2 && unsealKeys > 1 {
		return fmt.Errorf("When specifying more than 1 unseal key, you must also have more than one key required to unseal.")
	}

	v := connect(true)
	// Held until the new keys are on the screen, not only until they are here.
	var hold *signalHold
	defer func() { hold.release() }()
	keys, err := v.ReKeyWithInterrupt(unsealKeys, opt.Rekey.Threshold, gpgKeys, func(interrupt func() time.Duration) {
		hold = holdSignals(vault.RekeyUncertain, interrupt)
	})
	if err != nil {
		return err
	}

	// The old keys stopped working when the rekey completed, and nothing else
	// holds the new ones yet, so they are shown before saving them can fail.
	_, _ = fmt.Printf("@G{Your Vault has been re-keyed.} Please take note of your new unseal keys and @R{store them safely!}\n")
	for i, key := range keys {
		if len(opt.Rekey.GPG) == len(keys) {
			_, _ = fmt.Printf("Unseal key for @c{%s}:\n@y{%s}\n", opt.Rekey.GPG[i], key)
		} else {
			_, _ = fmt.Printf("Unseal key %d: @y{%s}\n", i+1, key)
		}
	}

	// Saved before a signal may end safe. The one that a closed terminal sends
	// leaves nobody to read the keys shown above.
	saved := ""
	if opt.Rekey.Persist {
		if err := v.SaveSealKeys(keys); err != nil {
			return fmt.Errorf("failed to save seal keys: %w", err)
		}
		saved = " and saved to secret/vault/seal/keys"
	}
	if sig := hold.release(); sig != nil {
		return fmt.Errorf("interrupted by a signal (%s) after the rekey completed: the new unseal keys were shown%s", sig, saved)
	}

	return nil
}
