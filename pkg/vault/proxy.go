package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	socks5 "github.com/armon/go-socks5"
	"github.com/cloudfoundry-community/safe/pkg/prompt"
	isatty "github.com/mattn/go-isatty"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/net/http/httpproxy"
)

// isTerminal reports whether fd is attached to an interactive terminal. A
// package variable, the same seam prompt.SetReader provides for stdin, so
// tests can simulate a tty or its absence without a real one.
var isTerminal = isatty.IsTerminal

type ProxyRouter struct {
	ProxyConf httpproxy.Config

	// proxyFunc is ProxyConf.ProxyFunc(), computed once at construction time.
	// ProxyFunc() re-parses the proxy URLs and recompiles the NoProxy matcher
	// on every call, and Proxy runs on every outbound HTTP request, so
	// caching it here turns per-request parsing into a one-time cost.
	proxyFunc func(*url.URL) (*url.URL, error)
}

func (n ProxyRouter) Proxy(req *http.Request) (*url.URL, error) {
	return n.proxyFunc(req.URL)
}

func NewProxyRouter() (*ProxyRouter, error) {
	httpProxy := getEnvironmentVariable("HTTP_PROXY", "http_proxy")
	httpsProxy := getEnvironmentVariable("HTTPS_PROXY", "https_proxy")

	allProxy := getEnvironmentVariable("SAFE_ALL_PROXY", "safe_all_proxy")
	if allProxy != "" {
		httpProxy = allProxy
		httpsProxy = allProxy
	}

	noProxy := getEnvironmentVariable("NO_PROXY", "no_proxy")

	knownHostsFile := getEnvironmentVariable("SAFE_KNOWN_HOSTS_FILE", "safe_known_hosts_file")
	skipHostKeyString := getEnvironmentVariable("SAFE_SKIP_HOST_KEY_VALIDATION", "safe_skip_host_key_validation")
	skipHostKeyValidation := false
	for _, trueString := range []string{"true", "yes", "1", "on"} {
		if strings.EqualFold(skipHostKeyString, trueString) {
			skipHostKeyValidation = true
			break
		}
	}
	if skipHostKeyValidation {
		fmt.Fprintf(os.Stderr, "WARNING: SSH host key validation disabled (SAFE_SKIP_HOST_KEY_VALIDATION=%s)\n", skipHostKeyString)
	}

	oldHTTPProxy := httpProxy
	var err error
	if strings.HasPrefix(httpProxy, "ssh+socks5://") {
		httpProxy, err = openSOCKS5Helper(httpProxy, knownHostsFile, skipHostKeyValidation)
		if err != nil {
			return nil, err
		}
	}

	if strings.HasPrefix(httpsProxy, "ssh+socks5://") {
		if httpsProxy == oldHTTPProxy {
			httpsProxy = httpProxy
		} else {
			httpsProxy, err = openSOCKS5Helper(httpsProxy, knownHostsFile, skipHostKeyValidation)
			if err != nil {
				return nil, err
			}
		}
	}

	proxyConf := httpproxy.Config{
		HTTPProxy:  httpProxy,
		HTTPSProxy: httpsProxy,
		NoProxy:    noProxy,
	}

	return &ProxyRouter{
		ProxyConf: proxyConf,
		proxyFunc: proxyConf.ProxyFunc(),
	}, nil
}

func openSOCKS5Helper(toOpen, knownHostsFile string, skipHostKeyValidation bool) (string, error) {
	u, err := url.Parse(toOpen)
	if err != nil {
		//Neither the URL nor the parser's own words are repeated here. The
		// parser quotes the part it could not read, and a URL is often
		// unreadable because of the password somebody put in it.
		return "", fmt.Errorf("could not parse proxy URL: it must look like ssh+socks5://user@host:port/path/to/private-key, with any special characters percent-encoded")
	}

	if u.User == nil {
		return "", fmt.Errorf("no user provided for SSH proxy")
	}

	if u.Port() == "" {
		u.Host = u.Host + ":22"
	}

	privateKeyPath := u.Query()["private-key"]

	if u.Path != "" && u.Path != "/" {
		privateKeyPath = append(privateKeyPath, u.Path)
	}

	if len(privateKeyPath) == 0 {
		return "", fmt.Errorf("no private key path provided")
	}

	if len(privateKeyPath) > 1 {
		return "", fmt.Errorf("more than one private key provided")
	}

	privateKeyContents, err := os.ReadFile(privateKeyPath[0])
	if err != nil {
		return "", fmt.Errorf("could not read private key file (%s): %w", privateKeyPath[0], err)
	}

	sshClient, err := StartSSHTunnel(SOCKS5SSHConfig{
		Host:                  u.Host,
		User:                  u.User.Username(),
		PrivateKey:            privateKeyContents,
		KnownHostsFile:        knownHostsFile,
		SkipHostKeyValidation: skipHostKeyValidation,
	})
	if err != nil {
		return "", fmt.Errorf("could not start SSH tunnel: %w", err)
	}

	socks5Addr, _, err := StartSOCKS5Server(sshClient.Dial)
	if err != nil {
		return "", fmt.Errorf("could not start SOCKS5 Server: %w", err)
	}

	// The closer is intentionally not stored here: the SOCKS5 listener must
	// remain open for the entire duration of the CLI process. The listener is
	// bound to a local ephemeral port and will be released when the process exits.
	return fmt.Sprintf("socks5://%s", socks5Addr), nil
}

func getEnvironmentVariable(variables ...string) string {
	for _, v := range variables {
		ret := os.Getenv(v)
		if ret != "" {
			return ret
		}
	}

	return ""
}

// SOCKS5SSHConfig contains configuration variables for setting up a SOCKS5
// proxy to be tunneled through an SSH connection.
type SOCKS5SSHConfig struct {
	Host                  string
	User                  string
	PrivateKey            []byte
	KnownHostsFile        string
	SkipHostKeyValidation bool
}

// StartSSHTunnel makes an SSH connection according to the given config. It
// returns an SSH client if it was successful and an error otherwise.
func StartSSHTunnel(conf SOCKS5SSHConfig) (*ssh.Client, error) {
	hostKeyCallback := ssh.InsecureIgnoreHostKey() // #nosec G106 - Default, will be overridden if SkipHostKeyValidation is false
	var hostKeyAlgos []string
	var err error

	if !conf.SkipHostKeyValidation {
		derivedDefault := conf.KnownHostsFile == ""
		if derivedDefault {
			if os.Getenv("HOME") == "" {
				return nil, fmt.Errorf("no home directory set and no known hosts file explicitly given; cannot validate host key")
			}
			conf.KnownHostsFile = filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts")
		}

		// Only create the file when its path was derived. A path the caller
		// named explicitly (SAFE_KNOWN_HOSTS_FILE) must fail hard if it is
		// missing rather than silently start empty -- see
		// knownHostsPromptCallback's error below, which is what a missing
		// explicit file now produces.
		if derivedDefault {
			if err = ensureKnownHostsFile(conf.KnownHostsFile); err != nil {
				return nil, err
			}
		}

		hostKeyCallback, err = knownHostsPromptCallback(conf.KnownHostsFile)
		if err != nil {
			return nil, fmt.Errorf("error opening known_hosts file at `%s': %w", conf.KnownHostsFile, err)
		}

		hostKeyAlgos, err = hostKeyAlgorithms(conf.KnownHostsFile, conf.Host)
		if err != nil {
			return nil, err
		}
	}

	privateKeySigner, err := ssh.ParsePrivateKey(conf.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("could not create signer for private key: %w", err)
	}

	sshConfig := &ssh.ClientConfig{
		User:              conf.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(privateKeySigner)},
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: hostKeyAlgos,
		Timeout:           30 * time.Second,
	}

	return dialSSH(conf.Host, sshConfig)
}

// dialSSH is ssh.Dial with config.Timeout covering the handshake as well as
// the connection. The host key is judged in the middle of the handshake, and
// that can mean asking somebody about it, so the clock stops for as long as
// the judging takes and starts again after it.
func dialSSH(addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", addr, config.Timeout)
	if err != nil {
		return nil, err
	}

	//A host that changes its key is judged again in the middle of a long
	// connection. By then the limit has done its work, and putting it back
	// would cut off a tunnel that is in use.
	var (
		mu   sync.Mutex
		open bool
	)
	limit := func(on bool) error {
		mu.Lock()
		defer mu.Unlock()
		if open {
			return nil
		}
		var deadline time.Time
		if on {
			deadline = time.Now().Add(config.Timeout)
		}
		return conn.SetDeadline(deadline)
	}

	limited := *config
	limited.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if err := limit(false); err != nil {
			return err
		}
		if err := config.HostKeyCallback(hostname, remote, key); err != nil {
			return err
		}
		return limit(true)
	}

	if err := limit(true); err != nil {
		_ = conn.Close()
		return nil, err
	}
	sshConn, channels, requests, err := ssh.NewClientConn(conn, addr, &limited)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	mu.Lock()
	open = true
	err = conn.SetDeadline(time.Time{})
	mu.Unlock()
	if err != nil {
		_ = sshConn.Close()
		return nil, err
	}
	return ssh.NewClient(sshConn, channels, requests), nil
}

// StartSOCKS5Server makes an SSH connection according to the given config, starts
// a local SOCKS5 server on a random port, and then returns the proxy
// address, a closer function to shut down the listener, and an error if
// startup was unsuccessful. Callers must call the closer when the tunnel is no
// longer needed to release the bound port and goroutine.
func StartSOCKS5Server(dialFn func(string, string) (net.Conn, error)) (addr string, closer func() error, err error) {
	socks5Server, err := socks5.New(&socks5.Config{
		Dial:     dialNamedFirst(dialFn),
		Resolver: farSideResolver{},
		//The library logs to standard output when it is given nowhere else,
		// in among whatever a script is reading from safe.
		Logger: log.New(os.Stderr, "", log.LstdFlags),
	})
	if err != nil {
		return "", nil, fmt.Errorf("error starting local SOCKS5 server: %w", err)
	}

	socks5Listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("error starting local SOCKS5 server: %w", err)
	}

	go func() {
		// Serve never returns nil; closing the listener is the normal
		// shutdown path, so only real accept failures are worth noise.
		if serr := socks5Server.Serve(socks5Listener); !errors.Is(serr, net.ErrClosed) {
			fmt.Fprintf(os.Stderr, "SOCKS5 proxy error: %s\n", serr)
		}
	}()

	return socks5Listener.Addr().String(), socks5Listener.Close, nil
}

// ensureKnownHostsFile creates an empty known_hosts file, and the directory
// holding it, if there is nothing there yet. Reading the file is how host keys
// are checked, and a file that does not exist cannot be read, so without this
// a machine that has never run ssh could not reach a host through the SSH
// proxy at all -- the connection failed before it was tried, and the advice in
// the error was to open a file that nothing was ever going to write. ssh
// itself creates the file on first use; so does safe now, and the first
// connection asks about the host key as it does under ssh.
func ensureKnownHostsFile(path string) error {
	if _, err := os.Stat(path); err == nil { // #nosec G703 -- path is $HOME/.ssh/known_hosts, derived from the invoking user's own HOME
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("could not read known_hosts file at `%s': %w", path, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil { // #nosec G703 -- path is $HOME/.ssh/known_hosts, derived from the invoking user's own HOME
		return fmt.Errorf("could not create directory for known_hosts file at `%s': %w", path, err)
	}

	//O_EXCL so that a file written between the check above and here is left
	// alone rather than emptied.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G304,G703 -- path is $HOME/.ssh/known_hosts, derived from the invoking user's own HOME
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return fmt.Errorf("could not create known_hosts file at `%s': %w", path, err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("could not create known_hosts file at `%s': %w", path, err)
	}

	return nil
}

// hostKeyAlgorithms orders the host key algorithms to ask host for so that the
// types of key known_hosts holds for it come first, as ssh does. A server has
// one key of each type and presents whichever the client puts first, so asking
// in a fixed order gets a key that is not on file from a host whose key is, and
// that is indistinguishable from a host that is not the one it claims to be.
//
// The order is all that changes. A host that has dropped the key on file still
// presents one of another type, and is refused for it rather than for having
// nothing in common. Certificates stay ahead of everything, because an entry
// for a certificate authority gives the type of the authority's key and not
// of the host's. The list is nil, which leaves the defaults alone, for a host
// that is not on file at all.
func hostKeyAlgorithms(knownHostsFile, host string) ([]string, error) {
	check, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("could not handle known hosts file: %w", err)
	}

	//There is no asking the file what it holds for a host, only whether a key
	// is right for it. A key made up on the spot never is, and the refusal
	// lists the ones that would have been.
	probe, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("could not generate a key to look up known hosts with: %w", err)
	}
	probeKey, err := ssh.NewPublicKey(probe)
	if err != nil {
		return nil, fmt.Errorf("could not generate a key to look up known hosts with: %w", err)
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(check(host, &net.TCPAddr{IP: net.IPv4zero}, probeKey), &keyErr) || len(keyErr.Want) == 0 {
		return nil, nil
	}

	var known []string
	for _, want := range keyErr.Want {
		if want.Key.Type() == ssh.KeyAlgoRSA {
			//One type of key, and three ways of signing with it.
			known = append(known, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
		known = append(known, want.Key.Type())
	}

	offered := ssh.SupportedAlgorithms().HostKeys
	if !fips140.Enabled() {
		//The client offers these by default too, for servers that have nothing
		// better, except where SHA-1 is not to be had.
		offered = append(offered, ssh.InsecureAlgorithms().HostKeys...)
	}

	var certs, first, rest []string
	for _, algo := range offered {
		if strings.Contains(algo, "-cert-") {
			certs = append(certs, algo)
		} else if !slices.Contains(known, algo) {
			rest = append(rest, algo)
		}
	}
	for _, algo := range known {
		if slices.Contains(offered, algo) && !slices.Contains(first, algo) {
			first = append(first, algo)
		}
	}
	return slices.Concat(certs, first, rest), nil
}

func knownHostsPromptCallback(knownHostsFile string) (ssh.HostKeyCallback, error) {
	tmpCallback, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("could not handle known hosts file: %w", err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		callbackErr := tmpCallback(hostname, remote, key)
		//If the base check is fine, then we just let the ssh request carry on
		if callbackErr == nil {
			return nil
		}

		//If we're here, we got some sort of error
		//Let's check if it was because the key wasn't trusted
		errAsKeyError, isKeyError := callbackErr.(*knownhosts.KeyError)
		if !isKeyError {
			return callbackErr
		}

		//If the error has hostnames listed under Want, it means that there was
		// a conflicting host key
		if len(errAsKeyError.Want) > 0 {
			//Point at the entry that conflicts with the key the host offered,
			// which is the one of the host's own type. Testing the candidate
			// already chosen rather than the one in hand named whichever entry
			// came last when the first happened to match and the first when it
			// did not, so the line reported was the wrong one either way, and
			// the reader who acted on it deleted a host key that was fine and
			// left the conflicting entry where it was.
			wantedKey := errAsKeyError.Want[0]
			for _, k := range errAsKeyError.Want {
				if k.Key.Type() == key.Type() {
					wantedKey = k
					break
				}
			}

			hostKeyConflictError := `
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!
Someone could be eavesdropping on you right now (man-in-the-middle attack)!
It is also possible that a host key has just been changed.
The fingerprint for the %[1]s key sent by the remote host is
%[2]s.
Please contact your system administrator.
Add correct host key in %[3]s to get rid of this message.
Offending %[6]s key in %[3]s:%[4]d
%[1]s host key for %[5]s has changed and safe uses strict checking.
Host key verification failed`
			//The offending line is named with the type of the key written on it,
			// which is the type of the key the host offered whenever there is an
			// entry of that type to conflict with.
			return fmt.Errorf(hostKeyConflictError,
				key.Type(), ssh.FingerprintSHA256(key), knownHostsFile, wantedKey.Line,
				hostname, wantedKey.Key.Type())
		}

		//If not, then the key doesn't exist in the host key file
		//Let's see if we can ask the user if they want to add it. The
		//prompt reads its answer from stdin, so whether it can run has to
		//depend on stdin being a terminal -- gating on stderr let a
		//redirected stdin (`safe -T bastion import < data.json`) be drained
		//by the prompt loop looking for "yes"/"no" while stderr happened to
		//be a terminal.
		if !isTerminal(os.Stdin.Fd()) || !promptAddNewKnownHost(hostname, remote, key) {
			//If its not a terminal or the user declined, we're rejecting it
			return fmt.Errorf("host key verification failed: %w", callbackErr)
		}

		if writeErr := writeKnownHosts(knownHostsFile, hostname, key); writeErr != nil {
			return writeErr
		}

		return nil
	}, nil
}

func promptAddNewKnownHost(hostname string, remote net.Addr, key ssh.PublicKey) bool {
	//Otherwise, let's ask the user
	fmt.Fprintf(os.Stderr, `The authenticity of host '%[1]s (%[2]s)' can't be established.
%[3]s key fingerprint is %[4]s
Are you sure you want to continue connecting (yes/no)? `, hostname, remote.String(), key.Type(), ssh.FingerprintSHA256(key))

	for {
		//A read that fails is the end of the matter. Answering nothing used to
		// leave the answer as it was and ask again, so stdin at its end -- a
		// pipe that is done, a job with no input attached -- spun here without
		// stopping, writing the prompt to stderr as fast as it could. No answer
		// is no.
		response, err := prompt.ReadLine()
		if err != nil {
			fmt.Fprintln(os.Stderr, "")
			return false
		}

		switch strings.TrimSpace(response) {
		case "yes":
			return true
		case "no":
			return false
		}

		fmt.Fprintf(os.Stderr, "Please type 'yes' or 'no': ")
	}
}

func writeKnownHosts(knownHostsFile, hostname string, key ssh.PublicKey) error {
	f, err := os.OpenFile(knownHostsFile, os.O_APPEND|os.O_RDWR, 0600) // #nosec G304,G703 -- known_hosts path from user-controlled SAFE_KNOWN_HOSTS_FILE env var
	if err != nil {
		return fmt.Errorf("could not open `%s' for reading: %w", knownHostsFile, err)
	}

	err = appendKnownHost(f, hostname, key)
	//A write can be accepted and still fail to land, which is only heard of
	// here. An error from the write itself is the one worth reporting.
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("Error when closing `%s': %w", knownHostsFile, cerr)
	}
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Warning: Permanently added '%s' (%s) to the list of known hosts.\n", hostname, key.Type())
	return nil
}

// appendKnownHost adds a line for the host's key to the end of f, on a line
// of its own whether or not the last one there was ended.
func appendKnownHost(f *os.File, hostname string, key ssh.PublicKey) error {
	fileInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("could not retrieve info for file `%s': %w", f.Name(), err)
	}

	if fileInfo.Size() != 0 {
		//Let's make sure we're writing to a new line...
		_, err := f.Seek(-1, 2)
		if err != nil {
			return fmt.Errorf("Error when seeking to end of `%s': %w", f.Name(), err)
		}

		lastByte := make([]byte, 1)
		_, err = f.Read(lastByte)
		if err != nil {
			return fmt.Errorf("Error when reading from `%s': %w", f.Name(), err)
		}

		if !bytes.Equal(lastByte, []byte("\n")) {
			//Need to append a newline
			_, err = f.Write([]byte("\n"))
			if err != nil {
				return fmt.Errorf("Error when writing to `%s': %w", f.Name(), err)
			}
		}
	}

	newKnownHostsLine := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key)
	if _, err = f.WriteString(newKnownHostsLine + "\n"); err != nil {
		return fmt.Errorf("Error when writing to `%s': %w", f.Name(), err)
	}
	return nil
}

// farSideResolver leaves every name as it is, which has the SOCKS5 server pass
// it to the dial function. The library's own resolver looks names up on this
// machine, and refuses the connection when that fails.
type farSideResolver struct{}

func (farSideResolver) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

// dialNamedFirst has the far side of the tunnel resolve the name it is asked
// to connect to, since that is the side the name was given for. When that
// comes to nothing, a name that only means something here, such as one in
// /etc/hosts, is looked up here and dialed by address.
//
// It also adapts ssh.Client.Dial, which takes no context, to what the SOCKS5
// server calls. The context is dropped: nothing here can cancel a dial that
// the far side has been asked for, and the limit on it is the HTTP client's.
func dialNamedFirst(base func(string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(network, addr)
		if err == nil {
			return conn, nil
		}

		host, port, serr := net.SplitHostPort(addr)
		if serr != nil || net.ParseIP(host) != nil {
			return nil, err
		}
		ip, rerr := net.ResolveIPAddr("ip", host)
		if rerr != nil {
			//The name means nothing here either, so why the far side could not
			// reach it is still the answer.
			return nil, err
		}
		conn, ierr := base(network, net.JoinHostPort(ip.IP.String(), port))
		if ierr != nil {
			return nil, fmt.Errorf("%w; it resolves to %s here, which failed too: %w", err, ip.IP, ierr)
		}
		return conn, nil
	}
}
