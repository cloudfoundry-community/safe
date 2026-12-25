package cli

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"

	fmt "github.com/jhunt/go-ansi"
	gocli "github.com/jhunt/go-cli"
	env "github.com/jhunt/go-envirotron"

	"github.com/cloudfoundry-community/safe/pkg/prompt"
	"github.com/cloudfoundry-community/safe/pkg/rc"
	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// Build metadata, populated by Main from values the main package receives
// via -ldflags. Empty in plain `go build` and `go test` runs.
var (
	Version   string
	BuildTime string
	GitCommit string
)

// CLI carries the parsed options and command runner shared by all command
// handlers. Each handler is a method on *CLI.
type CLI struct {
	opt *Options
	r   *Runner
}

// Sentinel errors returned by connectOrErr so the CLI layer can render the
// matching guidance. connect maps these to the user-facing messages.
var (
	errNoVaultTarget    = errors.New("not targeting a Vault")
	errNotAuthenticated = errors.New("not authenticated to a Vault")
)

// connectMu guards the process-lifetime client cache connectOrErr maintains
// so a chained command (`safe get a -- set b`) reuses one client, cert pool,
// and transport instead of paying for them per command.
var (
	connectMu     sync.Mutex
	cachedVault   *vault.Vault
	cachedConnKey string
)

// resetConnectCache clears the connectOrErr client cache. Tests only:
// production code never needs to invalidate the cache within a process
// lifetime.
func resetConnectCache() {
	connectMu.Lock()
	defer connectMu.Unlock()
	cachedVault, cachedConnKey = nil, ""
}

// connectCacheKey captures every environment input that shapes the client:
// target, auth, TLS, namespace, and the proxy family NewProxyRouter reads.
// VAULT_CACERT contributes a content hash, not the path: rc.Apply writes a
// fresh temp CA file per invocation, so the path changes even when the
// target does not, and a hash keys the cache on what the file actually says.
func connectCacheKey() string {
	parts := []string{
		os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN"),
		os.Getenv("VAULT_NAMESPACE"), os.Getenv("VAULT_SKIP_VERIFY"),
		os.Getenv("HTTP_PROXY"), os.Getenv("http_proxy"),
		os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy"),
		os.Getenv("SAFE_ALL_PROXY"), os.Getenv("safe_all_proxy"),
		os.Getenv("NO_PROXY"), os.Getenv("no_proxy"),
		os.Getenv("SAFE_KNOWN_HOSTS_FILE"), os.Getenv("SAFE_SKIP_HOST_KEY_VALIDATION"),
	}
	if ca := os.Getenv("VAULT_CACERT"); ca != "" {
		sum := ""
		if b, err := os.ReadFile(ca); err == nil { // #nosec G304 G703 -- VAULT_CACERT names the user's own CA file, and only its hash is used
			h := sha256.Sum256(b)
			sum = hex.EncodeToString(h[:])
		}
		parts = append(parts, sum)
	}
	return strings.Join(parts, "\x00")
}

// connectOrErr builds a Vault client from the standard VAULT_* environment.
// It returns a sentinel error (errNoVaultTarget or errNotAuthenticated) or the
// underlying vault.NewVault error instead of exiting, so the connection logic
// is unit testable. The CLI wrapper connect renders guidance and exits.
//
// A client that matches the current environment is reused across calls
// within the process so a chained command does not rebuild the transport
// (and leak an SSH tunnel, proxy.go:139-142) once per sub-command. A cache
// hit still re-validates the client's live URL against VAULT_ADDR: safe
// unseal/seal mutate a shared client's URL via SetURL to walk cluster nodes
// (internal/cli/server.go), so a stale hit would return a client still
// pointed at the last node it visited.
func connectOrErr(auth bool) (*vault.Vault, error) {
	var caCertPool *x509.CertPool
	if os.Getenv("VAULT_CACERT") != "" {
		contents, err := os.ReadFile(os.Getenv("VAULT_CACERT")) // #nosec G703 -- VAULT_CACERT is a standard Vault environment variable controlled by the user
		if err != nil {
			return nil, fmt.Errorf("could not read CA certificates from %s: %w", os.Getenv("VAULT_CACERT"), err)
		}

		caCertPool = x509.NewCertPool()
		caCertPool.AppendCertsFromPEM(contents)
	}

	url := os.Getenv("VAULT_ADDR")
	if url == "" {
		return nil, errNoVaultTarget
	}

	skipVerify := os.Getenv("VAULT_SKIP_VERIFY")
	// Parse VAULT_SKIP_VERIFY with Go/Vault-compatible bool semantics:
	// "false", "0", "no", "off" all disable skip; parse failure is conservative (do not skip).
	skipVerifyBool, parseErr := strconv.ParseBool(skipVerify)
	if parseErr != nil {
		skipVerifyBool = false
	}
	conf := vault.VaultConfig{
		URL:        url,
		Token:      os.Getenv("VAULT_TOKEN"),
		Namespace:  os.Getenv("VAULT_NAMESPACE"),
		SkipVerify: skipVerifyBool,
		CACerts:    caCertPool,
	}

	if auth && conf.Token == "" {
		return nil, errNotAuthenticated
	}

	key := connectCacheKey()

	connectMu.Lock()
	defer connectMu.Unlock()

	if cachedVault != nil && key == cachedConnKey {
		if canonical, err := vault.CanonicalURL(url); err == nil &&
			cachedVault.Client().Client.VaultURL.String() == canonical {
			// cmdAuth blanks the shared client's token via SetAuthToken("")
			// (internal/cli/target.go) without changing any cache-key input,
			// so re-sync the token the same way the URL is re-validated above.
			cachedVault.Client().Client.SetAuthToken(conf.Token)
			return cachedVault, nil
		}
	}

	v, err := vault.NewVault(conf)
	if err != nil {
		return nil, err
	}
	cachedVault, cachedConnKey = v, key
	return v, nil
}

// connect builds a Vault client, printing guidance and exiting on failure. It
// preserves the original CLI behavior; the testable core is connectOrErr.
func connect(auth bool) *vault.Vault {
	v, err := connectOrErr(auth)
	if err == nil {
		return v
	}

	switch {
	case errors.Is(err, errNoVaultTarget):
		_, _ = fmt.Fprintf(os.Stderr, "@R{You are not targeting a Vault.}\n")
		_, _ = fmt.Fprintf(os.Stderr, "Try @C{safe target https://your-vault alias}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe target alias}\n")
	case errors.Is(err, errNotAuthenticated):
		_, _ = fmt.Fprintf(os.Stderr, "@R{You are not authenticated to a Vault.}\n")
		_, _ = fmt.Fprintf(os.Stderr, "Try @C{safe auth ldap}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth github}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth okta}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth oidc}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth token}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth userpass}\n")
		_, _ = fmt.Fprintf(os.Stderr, " or @C{safe auth approle}\n")
	default:
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! %s}\n", err)
	}
	rc.Cleanup()
	os.Exit(1)
	return nil
}

// usesStrongbox reports whether a command should look for Strongbox alongside
// the Vault it is acting on. Strongbox is opt-in: only a target made with
// --strongbox has one, and a nil target -- an address straight from the
// environment -- never does.
func usesStrongbox(target *rc.Vault) bool {
	return target != nil && target.Strongbox
}

// targetAddress is the address the client returned by connect is talking to.
// rc.Apply sets it from the target the command named, so it holds for -T and
// for an environment-only configuration alike, where the config has no
// address to offer.
func targetAddress() string {
	return os.Getenv("VAULT_ADDR")
}

type Options struct {
	Insecure     bool `cli:"-k, --insecure"`
	Version      bool `cli:"-v, --version"`
	Help         bool `cli:"-h, --help"`
	Clobber      bool `cli:"--clobber, --no-clobber"`
	SkipIfExists bool
	Quiet        bool `cli:"--quiet"`

	// Behavour of -T must chain through -- separated commands.  There is code
	// that relies on this.  Will default to $SAFE_TARGET if it exists, or
	// the current safe target otherwise.
	UseTarget string `cli:"-T, --target" env:"SAFE_TARGET"`

	HelpCommand     struct{} `cli:"help"`
	CommandsCommand struct{} `cli:"commands"`
	VersionCommand  struct{} `cli:"version"`

	Envvars struct{} `cli:"envvars"`
	Targets struct {
		JSON bool `cli:"--json"`
	} `cli:"targets"`

	Status struct {
		ErrorIfSealed bool `cli:"-e, --err-sealed"`
	} `cli:"status"`

	Unseal struct{} `cli:"unseal"`
	Seal   struct{} `cli:"seal"`
	Env    struct {
		ForBash bool `cli:"--bash"`
		ForFish bool `cli:"--fish"`
		ForJSON bool `cli:"--json"`
	} `cli:"env"`

	Auth struct {
		Path string `cli:"-p, --path"`
		JSON bool   `cli:"--json"`
	} `cli:"auth, login"`

	Logout struct{} `cli:"logout"`
	Renew  struct{} `cli:"renew"`
	Ask    struct{} `cli:"ask"`
	Set    struct{} `cli:"set, write"`
	Paste  struct{} `cli:"paste"`
	Exists struct{} `cli:"exists, check"`

	Local struct {
		As            string   `cli:"--as"`
		File          string   `cli:"-f, --file"`
		Raft          string   `cli:"--raft"`
		Memory        bool     `cli:"-m, --memory"`
		Port          int      `cli:"-p, --port"`
		ClusterPort   int      `cli:"--cluster-port"`
		RootTokenFile string   `cli:"--root-token-file"`
		Config        []string `cli:"-c, --config"`
		Listener      []string `cli:"-l, --listener"`
		Engine        string   `cli:"-e, --engine"`
		KeepCurrent   bool     `cli:"--keep-current"`
	} `cli:"local"`

	Init struct {
		Single    bool `cli:"-s, --single"`
		NKeys     int  `cli:"--keys"`
		Threshold int  `cli:"--threshold"`
		JSON      bool `cli:"--json"`
		Sealed    bool `cli:"--sealed"`
		NoMount   bool `cli:"--no-mount"`
		Persist   bool `cli:"--persist, --no-persist"`
	} `cli:"init"`

	Rekey struct {
		NKeys     int      `cli:"--keys, --num-unseal-keys"`
		Threshold int      `cli:"--threshold, --keys-to-unseal"`
		GPG       []string `cli:"--gpg"`
		Persist   bool     `cli:"--persist, --no-persist"`
	} `cli:"rekey"`

	Get struct {
		KeysOnly bool `cli:"--keys"`
		Yaml     bool `cli:"--yaml"`
	} `cli:"get, read, cat"`

	Versions struct{} `cli:"versions,revisions"`

	List struct {
		Single bool `cli:"-1"`
		Quick  bool `cli:"-q, --quick"`
	} `cli:"ls"`

	Paths struct {
		ShowKeys bool `cli:"--keys"`
		Quick    bool `cli:"-q, --quick"`
		Exact    bool `cli:"--exact"`
	} `cli:"paths"`

	Tree struct {
		ShowKeys   bool `cli:"--keys"`
		HideLeaves bool `cli:"-d, --hide-leaves"`
		Quick      bool `cli:"-q, --quick"`
		Exact      bool `cli:"--exact"`
	} `cli:"tree"`

	Values struct {
		ShowKeys    bool     `cli:"--keys"`
		AllVersions bool     `cli:"-a, --all-versions"`
		Deleted     bool     `cli:"-d, --deleted"`
		Paths       []string `cli:"-p, --path"`
	} `cli:"values"`

	Target struct {
		JSON        bool     `cli:"--json"`
		Interactive bool     `cli:"-i, --interactive"`
		Strongbox   bool     `cli:"-s, --strongbox, --no-strongbox"`
		CACerts     []string `cli:"--ca-cert"`
		Namespace   string   `cli:"-n, --namespace"`
		KeepCurrent bool     `cli:"--keep-current"`

		Delete struct{} `cli:"delete, rm"`
	} `cli:"target"`

	Delete struct {
		Recurse bool `cli:"-R, -r, --recurse"`
		Force   bool `cli:"-f, --force"`
		Destroy bool `cli:"-D, -d, --destroy"`
		All     bool `cli:"-a, --all"`
	} `cli:"delete, rm"`

	Undelete struct {
		All bool `cli:"-a, --all"`
	} `cli:"undelete, unrm, urm"`

	Revert struct {
		Deleted bool `cli:"-d, --deleted"`
	} `cli:"revert"`

	Export struct {
		All     bool `cli:"-a, --all"`
		Deleted bool `cli:"-d, --deleted"`
		Typed   bool `cli:"--typed"`
		//Shallow leaves the number of a secret's oldest version out of a
		// versioned export, so an import numbers its versions from 1.
		Shallow bool `cli:"-s, --shallow"`
		//This does nothing but is kept for backwards-compat
		OnlyAlive bool `cli:"-o, --only-alive"`
	} `cli:"export"`

	Import struct {
		IgnoreDestroyed bool `cli:"-I, --ignore-destroyed"`
		IgnoreDeleted   bool `cli:"-i, --ignore-deleted"`
		Shallow         bool `cli:"-s, --shallow"`
	} `cli:"import"`

	Move struct {
		Recurse bool `cli:"-R, -r, --recurse"`
		Force   bool `cli:"-f, --force"`
		Deep    bool `cli:"-d, --deep"`
	} `cli:"move, rename, mv"`

	Copy struct {
		Recurse bool `cli:"-R, -r, --recurse"`
		Force   bool `cli:"-f, --force"`
		Deep    bool `cli:"-d, --deep"`
	} `cli:"copy, cp"`

	Gen struct {
		Policy string `cli:"-p, --policy"`
		Length int    `cli:"-l, --length"`
	} `cli:"gen, auto, generate"`

	SSH     struct{} `cli:"ssh"`
	RSA     struct{} `cli:"rsa"`
	DHParam struct{} `cli:"dhparam, dhparams, dh"`
	Prompt  struct{} `cli:"prompt"`
	Vault   struct{} `cli:"vault!"`
	Fmt     struct {
		Cost int `cli:"--cost"`
	} `cli:"fmt"`

	Curl struct {
		DataOnly bool `cli:"--data-only"`
	} `cli:"curl"`

	UUID   struct{} `cli:"uuid"`
	Option struct{} `cli:"option"`

	X509 struct {
		Validate struct {
			CA         bool     `cli:"-A, --ca"`
			SignedBy   string   `cli:"-i, --signed-by"`
			NotRevoked bool     `cli:"-R, --not-revoked"`
			Revoked    bool     `cli:"-r, --revoked"`
			NotExpired bool     `cli:"-E, --not-expired"`
			Expired    bool     `cli:"-e, --expired"`
			Name       []string `cli:"-n, --for"`
			Bits       []int    `cli:"-b, --bits"`
		} `cli:"validate, check"`

		Issue struct {
			CA           bool     `cli:"-A, --ca"`
			Subject      string   `cli:"-s, --subj, --subject"`
			Type         string   `cli:"--type"`
			Bits         int      `cli:"-b, --bits"`
			Curve        string   `cli:"--curve"`
			SignedBy     string   `cli:"-i, --signed-by"`
			Name         []string `cli:"-n, --name"`
			TTL          string   `cli:"-t, --ttl"`
			KeyUsage     []string `cli:"-u, --key-usage"`
			SigAlgorithm string   `cli:"-l, --sig-algorithm"`
		} `cli:"issue"`

		Revoke struct {
			SignedBy string `cli:"-i, --signed-by"`
		} `cli:"revoke"`

		Renew struct {
			Subject      string   `cli:"-s, --subj, --subject"`
			Name         []string `cli:"-n, --name"`
			SignedBy     string   `cli:"-i, --signed-by"`
			TTL          string   `cli:"-t, --ttl"`
			KeyUsage     []string `cli:"-u, --key-usage"`
			SigAlgorithm string   `cli:"-l, --sig-algorithm"`
		} `cli:"renew"`

		Reissue struct {
			Subject      string   `cli:"-s, --subj, --subject"`
			Name         []string `cli:"-n, --name"`
			Type         string   `cli:"--type"`
			Bits         int      `cli:"-b, --bits"`
			Curve        string   `cli:"--curve"`
			SignedBy     string   `cli:"-i, --signed-by"`
			TTL          string   `cli:"-t, --ttl"`
			KeyUsage     []string `cli:"-u, --key-usage"`
			SigAlgorithm string   `cli:"-l, --sig-algorithm"`
		} `cli:"reissue"`

		Show struct {
		} `cli:"show"`

		CRL struct {
			Renew bool `cli:"--renew"`
		} `cli:"crl"`
	} `cli:"x509"`
}

// newRegisteredRunner builds a Runner with every safe command registered,
// wired to a CLI that holds opt. This is the whole command table the shipped
// binary uses: Main calls it, and tests call it to reach the registered help
// topics without going through os.Exit.
func newRegisteredRunner(opt *Options) *Runner {
	r := NewRunner()

	c := &CLI{opt: opt, r: r}

	r.Dispatch("version", &Help{
		Summary: "Print the version of the safe CLI",
		Usage:   "safe version",
		Type:    AdministrativeCommand,
	}, c.cmdVersion)

	r.Dispatch("help", &Help{
		Summary: "Print help for safe, or for one of its commands",
		Usage:   "safe help [command]",
		Type:    MiscellaneousCommand,
	}, c.cmdHelp)

	r.Dispatch("commands", &Help{
		Summary: "List the commands safe knows",
		Usage:   "safe commands",
		Type:    MiscellaneousCommand,
	}, c.cmdCommands)

	r.Dispatch("envvars", &Help{
		Summary:     "Print the environment variables safe reads",
		Usage:       "safe envvars",
		Type:        MiscellaneousCommand,
		Description: envvarsHelp,
	}, c.cmdEnvvars)

	r.Dispatch("targets", &Help{
		Summary: "List all targeted Vaults",
		Usage:   "safe targets",
		Type:    AdministrativeCommand,
	}, c.cmdTargets)

	r.Dispatch("target", &Help{
		Summary: "Target a new Vault, or set your current Vault target",
		Description: `Target a new Vault by giving its URL and an ALIAS to call
it by, or set your current target by naming a Vault that is already known. A
name is either the alias a target was given or the URL it is at.

A URL carries the scheme it is reached over, as in https://vault.example.com,
and that is how it is told apart from the alias: the two may be given in either
order. Two arguments where neither is a URL are refused rather than guessed at.

The flags below apply to the two-argument form, which is where a target is
described. -k also applies on its own, where it marks an already-known target
as skipping validation from then on.

-k (--insecure) specifies to skip x509 certificate validation. This only has an
effect if the given URL uses an HTTPS scheme.

-s (--strongbox) specifies that the targeted Vault has a strongbox deployed at
its IP on port :8484, and the seal-state commands -- status, seal, unseal --
should ask it about every node in the cluster. Without it, which is the
default, those commands speak to the targeted Vault alone through Vault's own
API, which any Vault can answer. --no-strongbox is still accepted.

-n (--namespace) specifies a Vault Enterprise namespace to run commands against
for this target.

--ca-cert can be either a PEM-encoded certificate value or filepath to a
PEM-encoded certificate. The given certificate will be trusted as the signing
certificate to the certificate served by the Vault server. This flag can be
provided multiple times to provide multiple CA certificates.

--keep-current adds or updates the target without making it the current one,
and leaves the current target exactly as it was. It applies only to
safe target <name> <url>.
`,
		Usage: "safe [-k] [--[no]-strongbox] [-n] [--ca-cert] [--keep-current] target [URL] [ALIAS] | safe target -i",
		Type:  AdministrativeCommand,
	}, c.cmdTarget)

	r.Dispatch("target delete", &Help{
		Summary: "Forget about a targeted Vault",
		Description: `Remove a target, and the token stored with it, from
~/.saferc. The target is named the way it is named everywhere else: by its
alias or by its URL. A name that reaches no target is an error rather than a
success.

Deleting the current target leaves nothing targeted; the other targets are
left alone.
`,
		Usage: "safe target delete ALIAS",
		Type:  DestructiveCommand,
	}, c.cmdTargetDelete)

	r.Dispatch("status", &Help{
		Summary: "Print the status of the current target's backend nodes",
		Type:    AdministrativeCommand,
		Usage:   "safe status",
		Description: `
Returns the seal status of the targeted Vault, read from its @C{/sys/health}
endpoint, which any Vault can answer.

If the target was made with @B{--strongbox}, strongbox is queried instead for
the seal status of every node in the cluster.

The following options are recognized:

	-e, --err-sealed  Causes safe to exit with a non-zero code if any of the
	                  queried Vaults are sealed.
		`,
	}, c.cmdStatus)

	r.Dispatch("local", &Help{
		Summary: "Run a local vault",
		Usage:   "safe local (--memory|--file path/to/dir|--raft path/to/dir) [--as name] [--port port] [--cluster-port port] [--root-token-file path] [--keep-current] [--engine vault|bao] [--config key=value ...] [--listener key=value ...]",
		Description: `
Spins up a new Vault instance.

By default, an unused port between 8201 and 9999 (inclusive) will be selected as
the Vault listening port. You may manually specify a port with the -p/--port
flag.

The new Vault will be initialized with a single seal key, targeted with
a catchy name, authenticated by the new root token, and populated with a
secret/handshake!

With --keep-current the new Vault is registered under its name in ~/.saferc,
with its root token, but is not selected, so your current target never changes
and stays as it was when the local Vault shuts down.

If you just need a transient Vault for testing or experimentation, and
don't particularly care about the contents of the Vault, specify the
--memory/-m flag and get an in-memory backend.

If, on the other hand, you want to keep the Vault around, possibly
spinning it down when not in use, specify the --file/-f flag, and give it
the path to a directory to use for the file backend.  The files created
by the mechanism will be encrypted.  You will be given the seal key for
subsequent activations of the Vault.

OpenBao 2.7 removed the file storage backend.  To keep data around with
it, use --raft <dir> instead, which runs a single-node integrated raft
store in that directory (created with mode 0700 if it does not exist).
It is initialized, unsealed, and targeted exactly like --file, and you are
given the same seal key to unseal it again.  Exactly one of --memory,
--file, and --raft must be given.

A raft vault also runs a cluster listener.  It binds the port above the
API port unless --cluster-port names another one, which helps when
several local vaults run side by side.  safe checks that the cluster
port is free before it starts, because the engine would otherwise carry
on without a cluster listener and say so only in its own log.
--cluster-port applies only to --raft.

To reopen an existing --file or --raft vault, safe needs its seal key,
which it prompts for (or reads from standard input), and a root token.
If you still have the root token, put it in a file that only you can
read and pass --root-token-file:

  safe local --raft path/to/dir --root-token-file path/to/root.key \
    < path/to/unseal.key

safe reads the file before it starts the server, so the token never
appears on a command line or in the server's environment.  After unseal
it asks the server about the token and requires the root policy.  A
token the server rejects stops safe with "The root token in <file> was
rejected by <engine>", and one without the root policy stops it with
"The root token in <file> is not a root token".  safe never prints the
token.  The option is refused with --memory, and with storage that is
not initialized yet.

safe can run either HashiCorp Vault or OpenBao, whose server, secrets,
auth, and operator commands are the same.  By default it uses whichever
of 'vault' or 'bao' it finds first on $PATH, in that order, so that
installing OpenBao alongside an existing Vault does not change which
server this command starts.  Pin one with -e/--engine, or set
SAFE_ENGINE in your environment to change the default without passing
the flag every time.  A pinned engine that is not installed is an
error rather than a fallback to the other one.

Without --root-token-file, reopening a vault generates a new root token
through the sys/generate-root API.  OpenBao disabled that API by default
in 2.5.3, so under OpenBao a reopen needs --root-token-file.  If the
root token is lost, only --engine vault can still generate a new one.

To tune the generated configuration, pass key=value pairs:

  -c/--config key=value     Set a top-level configuration option, e.g.
                            --config max_json_string_value_length=8388608
  -l/--listener key=value   Set an option on the tcp listener stanza, e.g.
                            --listener proxy_protocol_behavior=use_always

Both flags may be repeated.  Values that look like integers, floats, or
booleans are written unquoted; everything else is quoted as a string.  A
key matching a default (disable_mlock, address, tls_disable) overrides it.
safe only checks that each pair is well-formed; the engine validates the
rest, and its error is reported if the server refuses to start.
`,
		Type: AdministrativeCommand,
	}, c.cmdLocal)

	r.Dispatch("init", &Help{
		Summary: "Initialize a new vault",
		Usage:   "safe init [--keys #] [--threshold #] [--single] [--json] [--no-mount] [--sealed]",
		Description: `
Initializes a brand new Vault backend, generating new seal keys, and an
initial root token.  This information will be printed out, so that you
can save it somewhere secure (encrypted drive, password manager, etc.)

By default, Vault is initialized with 5 unseal keys, 3 of which are
required to unseal the Vault after a restart.  You can adjust this via
the --keys and --threshold options.  The --single option is a shortcut
for specifying a single key and a threshold of 1.

Once the Vault is initialized, safe will unseal it automatically, using
the newly minted seal keys, unless you pass it the --sealed option.
The root token will also be stored in the ~/.saferc file, saving you the
trouble of calling 'safe auth token' yourself.

The --json flag causes 'safe init' to print out the seal keys and initial
root token in a machine-friendly JSON format, that looks like this:

    {
      "root_token": "05f28556-db0a-f76f-3c26-40de20f28cee"
      "seal_keys": [
        "jDuvcXg7s4QnjHjwN9ydSaFtoMj8YZWrO8hRFWT2PoqT",
        "XiE5cq0+AsUcK8EK8GomCsMdylixwWa8tM2L991OHcry",
        "F9NbroyispQTCMHBWBD5+lYxMEms5hntwsrxcdZx1+3w",
        "3scP3yIdfLv9mr0YbxZRClpPNSf5ohVpWmxrpRQ/a9JM",
        "NosOaAjZzvcdHKBvtaqLDRwWSG6/XkLwgZHvnIvAhOC5"
      ]
    }

This can be used to automate the setup of Vaults for test/dev purposes,
which can be quite handy.

By default, the seal keys will also be stored in the Vault itself,
unless you specify the --no-persist flag.  They will be written to
secret/vault/seal/keys, as key1, key2, ... keyN. Note that if
--sealed is also set, this option is ignored (since the Vault will
remain sealed).

In more recent versions of Vault, the "secret" mount is not mounted
by default. Safe will ensure that the mount is mounted anyway unless
the --no-mount option is given. The flag will not unmount an existing
secret mount in versions of Vault which mount "secret" by default.
Note that if --sealed is also set, this option is ignored (since the
Vault will remain sealed).

`,
		Type: AdministrativeCommand,
	}, c.cmdInit)

	r.Dispatch("unseal", &Help{
		Summary: "Unseal the current target",
		Usage:   "safe unseal",
		Type:    AdministrativeCommand,
	}, c.cmdUnseal)

	r.Dispatch("seal", &Help{
		Summary: "Seal the current target",
		Usage:   "safe seal",
		Type:    AdministrativeCommand,
	}, c.cmdSeal)

	r.Dispatch("env", &Help{
		Summary: "Print the environment variables for the current target",
		Usage:   "safe env",
		Description: `
Print the environment variables representing the current target.

 --bash   Format the environment variables to be used by Bash.

 --fish   Format the environment variables to be used by fish.

 --json   Format the environment variables in json format.

Give one of them: naming two is an error.

Values written for a shell are quoted for that shell, so quote the command
substitution that reads them back:

    eval "$(safe env --bash)"

Please note that if you specify --json, --bash or --fish then the output will be
written to STDOUT instead of STDERR to make it easier to consume.
		`,
		Type: AdministrativeCommand,
	}, c.cmdEnv)

	r.Dispatch("auth", &Help{
		Summary: "Authenticate to the current target",
		Usage:   "safe auth [--path <value>] (token|github|oidc|ldap|okta|userpass|approle)",
		Description: `
Set the authentication token sent when talking to the Vault.

Supported auth backends are:

token     Set the Vault authentication token directly.
github    Provide a Github personal access (oauth) token.
ldap      Provide LDAP user credentials.
okta      Provide Okta user credentials.
oidc      Complete OIDC auth flow
userpass  Provide a username and password registered with the UserPass backend.
approle   Provide a client ID and client secret registered with the AppRole backend.
status    Get information about current authentication status

Flags:
  -p, --path  Set the path of the auth backend mountpoint. For those who are
              familiar with the API, this is the part that comes after v1/auth.
              Defaults to the name of auth type (e.g. "userpass"), which is
              the default when creating auth backends with the Vault CLI.
  --json      For auth status, returns the information as a JSON object.
`,
		Type: AdministrativeCommand,
	}, c.cmdAuth)

	r.Dispatch("logout", &Help{
		Summary: "Forget the authentication token of the currently targeted Vault",
		Usage:   "safe logout\n",
		Type:    AdministrativeCommand,
	}, c.cmdLogout)

	r.Dispatch("renew", &Help{
		Summary: "Renew one or more authentication tokens",
		Usage:   "safe renew [all]\n",
		Type:    AdministrativeCommand,
		Description: `
Puts off the expiry of the token 'safe' authenticated with, without
authenticating again. It extends the life of the token already saved
for the target; it does not obtain a new one, and a token that has
already expired cannot be renewed.

Without arguments, the token renewed is the one belonging to the
target you are on, or to the target named by --target.

With 'all', every configured target is renewed, in the order that
'safe targets' lists them. A target with no saved token is skipped.
A target that could not be renewed is reported and the rest are
renewed anyway; the command then exits non-zero with a count of what
failed. --target names a single target and is ignored in this form.
`,
	}, c.cmdRenew)

	r.Dispatch("ask", &Help{
		Summary: "Create or update an insensitive configuration value",
		Usage:   "safe ask PATH NAME=[VALUE] [NAME ...]",
		Type:    DestructiveCommand,
		Description: `
Update a single path in the Vault with new or updated named attributes.
Any existing name/value pairs not specified on the command-line will
be left alone, with their original values.

You will be prompted to provide (without confirmation) any values that
are omitted. Unlike the 'safe set' and 'safe paste' commands, data entry
is NOT obscured.
`,
	}, c.cmdAsk)

	r.Dispatch("set", &Help{
		Summary: "Create or update a secret",
		Usage:   "safe set PATH NAME=[VALUE] [NAME ...]",
		Type:    DestructiveCommand,
		Description: `
Update a single path in the Vault with new or updated named attributes.
Any existing name/value pairs not specified on the command-line will be
left alone, with their original values.

Values can be provided a number of different ways.

    safe set secret/path key=value

Will set "key" to "value", but that exposes the value in the process table
(and possibly in shell history files).  This is normally fine for usernames,
IP addresses, and other public information.

If this worries you, leave off the '=value', and safe will prompt you.

    safe set secret/path key

Some secrets perfer to live on disk, in files.  Certificates, private keys,
really long secrets that are tough to type, etc.  For those, you can use
the '@' notation:

    safe set secret/path key@path/to/file

This causes safe to read the file 'path/to/file', relative to the current
working directory, and insert the contents into the Vault.

A value has to be UTF-8 text, however it is given.  Encode anything else first,
for example with base64.
`,
	}, c.cmdSet)

	r.Dispatch("paste", &Help{
		Summary: "Create or update a secret",
		Usage:   "safe paste PATH NAME=[VALUE] [NAME ...]",
		Type:    DestructiveCommand,
		Description: `
Works just like 'safe set', updating a single path in the Vault with new or
updated named attributes.  Any existing name/value pairs not specified on the
command-line will be left alone, with their original values.

You will be prompted to provide any values that are omitted, but unlike the
'safe set' command, you will not be asked to confirm those values.  This makes
sense when you are pasting in credentials from an external password manager
like 1password or Lastpass.
`,
	}, c.cmdPaste)

	r.Dispatch("exists", &Help{
		Summary: "Check to see if a secret exists in the Vault",
		Usage:   "safe exists PATH",
		Type:    NonDestructiveCommand,
		Description: `
When you want to see if a secret has been defined, but don't need to know
what its value is, you can use 'safe exists'.  PATH can either be a partial
path (i.e. 'secret/accounts/users/admin') or a fully-qualified path that
incudes a name (like 'secret/accounts/users/admin:username').

'safe exists' does not produce any output, and is suitable for use in scripts.

The process will exit 0 (zero) if PATH exists in the current Vault.
Otherwise, it will exit 1 (one).  If unrelated errors, like network timeouts,
certificate validation failure, etc. occur, they will be printed as well.
`,
	}, c.cmdExists)

	r.Dispatch("get", &Help{
		Summary: "Retrieve the key/value pairs (or just keys) of one or more paths",
		Usage:   "safe get [--keys] [--yaml] PATH [PATH ...]",
		Description: `
Allows you to retrieve one or more values stored in the given secret, or just the
valid keys.  It operates in the following modes:

If a single path is specified that does not include a :key suffix, the output
will be the key:value pairs for that secret, in YAML format.  It will not include
the specified path as the base hash key; instead, it will be output as a comment
behind the document indicator (---).  To force it to include the full path as
the root key, specify --yaml.

If a single path is specified including the :key suffix, the single value of that
path:key will be output in string format.  To force the use of the fully qualified
{path: {key: value}} output in YAML format, use --yaml option.

If a single path is specified along with --keys, the list of keys for that given
path will be returned.  If that path does not contain a secret (ie its not a
leaf node or does not exist), it is an error.  If a specific key is specified,
it will output only that key, and it is an error if the secret does not have it.
You can specify --yaml to force YAML output, which treats what is missing the
way it does for more than one path.

If you specify more than one path, output is forced to be YAML, with the primary
hash key being the requested path (not including the key if provided).  If --keys
is specified, the next level will contain the keys found under that path; if the
path included a key component, only the specified keys will be present.  Without
the --keys option, the key: values for each found (or requested) key for the path
will be output.

If an invalid key or path is requested, an error will be output and nothing else
unless the --keys option is specified.  In that case, the error will be displayed
as a warning, but the output will be provided with an empty array for a path
where nothing was found.  Any other failure, such as a path you do not have
permission to read, is still an error.
`,
		Type: NonDestructiveCommand,
	}, c.cmdGet)

	r.Dispatch("versions", &Help{
		Summary: "Print information about the versions of one or more paths",
		Usage:   "safe versions PATH [PATHS...]",
		Type:    NonDestructiveCommand,
	}, c.cmdVersions)

	r.Dispatch("ls", &Help{
		Summary: "Print the keys and sub-directories at one or more paths",
		Usage:   "safe ls [-1|-q] [PATH ...]",
		Type:    NonDestructiveCommand,
		Description: `
	Specifying the -1 flag will print one result per line.

	A secret is listed only if its newest version can still be read, which
	costs one version lookup per secret. The lookup reads version metadata
	and not the secret, so listing a folder needs no access to the values
	in it. Specifying the -q flag skips the lookup, which is quicker on a
	large folder and lists the secrets that have been marked as deleted
	along with the rest. Only a kv v2 mount keeps versions, so neither the
	check nor -q does anything on a kv v1 mount.
`,
	}, c.cmdLs)

	r.Dispatch("tree", &Help{
		Summary: "Print a tree listing of one or more paths",
		Usage:   "safe tree [-d|--exact|--keys] [PATH ...]",
		Type:    NonDestructiveCommand,
		Description: `
Walks the hierarchy of secrets stored underneath a given path, listing all
reachable name/value pairs and displaying them in a tree format.  If '-d' is
given, only the containing folders will be printed; this more concise output
can be useful when you're trying to get your bearings.

By default, safe does not check whether the newest version of each secret on a
kv v2 mount has been deleted or destroyed. Secrets which would 404 in an attempt
to read them may therefore appear in the tree, but the listing is often
considerably quicker for larger vaults. If '--exact' is given, safe makes the
check and leaves those secrets out. '-q' is still accepted, and names the
default. Neither flag does anything for kv v1 mounts.

If '--keys' is given, the keys within each secret will be drawn below it, each
on a line of its own as :key.
`,
	}, c.cmdTree)

	r.Dispatch("paths", &Help{
		Summary: "Print all of the known paths, one per line",
		Usage:   "safe paths [--exact|--keys] PATH [PATH ...]",
		Type:    NonDestructiveCommand,
		Description: `
Walks the hierarchy of secrets stored underneath a given path, listing all
reachable name/value pairs and displaying them in a list.

By default, safe does not check whether the newest version of each secret on a
kv v2 mount has been deleted or destroyed. Secrets which would 404 in an attempt
to read them may therefore appear in the listing, but it is often considerably
quicker for larger vaults. If '--exact' is given, safe makes the check and
leaves those secrets out. '-q' is still accepted, and names the default. Neither
flag does anything for kv v1 mounts.

If '--keys' is given, a line is printed for each key, as path:key, rather than
for each secret.
`}, c.cmdPaths)

	r.Dispatch("values", &Help{
		Summary: "Find secrets containing specified values",
		Usage:   "safe values [--keys] [-ad] [-p PATH ...] [VALUE ...]",
		Type:    NonDestructiveCommand,
		Description: `
Searches the hierarchy of secrets for any whose stored values equal one of
the given values. Matching is exact, case-sensitive, and against whole
values; no substring or pattern matching is performed. Only the latest live
version of each secret is inspected -- secrets whose newest version has been
deleted or destroyed are not searched.

-a (--all-versions) searches every readable version of each secret instead,
which is what an audit of a leaked value wants: a credential that was
rotated away still sits in the history. Each match is then reported as
path^version, so a hit on a superseded version can be told apart from one on
the value in use and read back exactly as printed. Only the versions that can
be read without writing are searched; add -d for the deleted ones. On a kv v1
mount, where a secret has only the one version, this reports every match as
version 1.

-d (--deleted) searches deleted versions too, by undeleting each one, reading
it, and deleting it again -- the same cycle safe export -d uses. It writes to
the Vault to answer the question, and an interrupted search can leave a
version undeleted, so reach for it when a leaked credential has to be tracked
down wherever it landed. Destroyed versions are gone and are searched by
neither flag. Matches carry their version number under -d as well, since a
match may be sitting in a version that is no longer live.

Search locations are given with -p (--path), which may be repeated to search
several subtrees. The flag value must be a separate argument; the --path=x
form is not supported. If no -p is given, the search defaults to the
'secret' mount. The root of each search path must be readable or the command
fails. Subtrees the authenticated token cannot read are skipped, and a count
of skipped subtrees is reported on standard error, since skipped subtrees
mean the results may be incomplete.

Every non-flag argument is a value to search for. A value of @- reads the
value from standard input, @FILE reads it from FILE, and a leading @@
escapes a literal @. Values beginning with '-' cannot be passed on the
command line; supply them via @FILE, @-, or the prompt. If no values are
given, safe prompts for a single value without echoing it, which also keeps
the value out of shell history and process listings.

By default each matching secret path is printed once per line; with --keys,
each match is printed as path:key instead.
`}, c.cmdValues)

	r.Dispatch("delete", &Help{
		Summary: "Remove one or more path from the Vault",
		Usage:   "safe delete [-rfDa] PATH [PATH ...]",
		Type:    DestructiveCommand,
		Description: `
-d (--destroy) will cause KV v2 secrets to be destroyed instead of
being marked as deleted. For KV v1 backends, this would do nothing.
-a (--all) will delete (or destroy) every version of the secret instead
of the latest one.
-r (--recurse) removes a whole tree of secrets, asking first unless
-f (--force) is given. -f also carries on past a path that holds no
secret.

A path may name a single key, and may name a version as well. Removing
a key writes what is left of the secret as a new version; a version
already written is never rewritten. Naming a key alongside an older
version therefore only works when that version holds nothing but the
key, and what goes is the version itself. Anything else is refused —
safe copy is the command that reads a key out of an old version.

-d and -a work on whole versions, so with a key they apply only when
the key is the whole secret. Where the secret holds other keys the key
would stay behind in the versions already written, and the request is
refused rather than answered with a new version that leaves the old
value where it was.

-a works on every version there is, and -r on a tree of secrets, so
neither can be given a path that names one version, nor -r a path that
names a key. Each pair asks for two different things at once and is
refused. Every path given is read this way before any of them is
removed, so a refusal on the last one leaves the rest where they were.

After that every path is tried. One that cannot be deleted does not stop
the ones after it, and safe reports each failure and exits 1.
`}, c.cmdDelete)

	r.Dispatch("undelete", &Help{
		Summary: "Undelete a soft-deleted secret from a V2 backend",
		Usage:   "safe undelete PATH [PATH ...]",
		Type:    DestructiveCommand,
		Description: `
If no version is specified, this attempts to undelete the newest version of the secret
This does not error if the specified version exists but is not deleted
This errors if the secret or version does not exist, of if the particular version has
been irrevocably destroyed. An error also occurs if a key is specified.

-a (--all) undeletes all versions of the given secret.
`}, c.cmdUndelete)

	r.Dispatch("revert", &Help{
		Summary: "Revert a secret to a previous version",
		Usage:   "safe revert PATH VERSION",
		Type:    DestructiveCommand,
		Description: `
-d (--deleted) will handle deleted versions by undeleting them, reading them, and then
redeleting them.
`}, c.cmdRevert)

	r.Dispatch("export", &Help{
		Summary: "Export one or more subtrees for migration / backup purposes",
		Usage:   "safe export [-ad] [--typed] PATH [PATH ...]",
		Type:    NonDestructiveCommand,
		Description: `
Normally, the export will get only the latest version of each secret, and encode it in a format that is backwards-
compatible with pre-1.0.0 versions of safe (and newer versions).
-a (--all) will encode all versions of each secret.
-d (--deleted) will cause safe to undelete, read, and then redelete deleted secrets in order to encode them in the
backup. Without this, a deleted version is recorded as destroyed, and a secret whose latest version is deleted is left
out.

The export uses the V2 format when some secret in it has more than one version, or has one that is deleted or
destroyed. V2 is incompatible with versions of safe prior to v1.0.0

If something under a path cannot be read for lack of permission, safe still prints the export of the rest, and then
reports how much is missing and exits 1.

--typed writes the V3 format, always, even when every value is a string. V3 keeps versions the way V2 does and carries
each value as its JSON, so that import writes back an object, list, number, boolean, or null (which the vault CLI and
Terraform can write) with the same type. Without --typed, such a value is flattened to the JSON text safe get shows,
and the export is V1 or V2 as above. V3 is written only with --typed, and a safe older than v1.26.0 cannot import it.
`}, c.cmdExport)

	r.Dispatch("import", &Help{
		Summary: "Import name/value pairs into the current Vault",
		Usage:   "safe import <backup/file.json",
		Type:    DestructiveCommand,
		Description: `
Import reads any of the formats safe export writes (V1, V2, or V3) and tells them apart from the file itself. It
refuses anything else, including a format version it does not know, before it writes anything. Values in a V3 file
are written back with their JSON types.

-I (--ignore-destroyed) will keep destroyed versions from being replicated in the import by
inserting garbage data and then destroying it (which is originally done to preserve version numbering).
-i (--ignore-deleted) will ignore deleted versions from being written during the import.
-s (--shallow) will write only the latest version for each secret, of those that -I and -i do not ignore.

A secret the file holds one version of is added on top of whatever is at its path, and the versions there are kept. A
secret the file holds several versions of replaces everything at its path, and so does every secret with -s.

A secret that has no keys in a V1 file, or no version left to write from a V2 or V3 file, is skipped with a warning,
and whatever is at its path is left alone.
`}, c.cmdImport)

	r.Dispatch("move", &Help{
		Summary: "Move a secret from one path to another",
		Usage:   "safe move [-rfd] OLD-PATH NEW-PATH",
		Type:    DestructiveCommand,
		Description: `
Specifying the --deep (-d) flag will cause versions to be grabbed from the source
and overwrite all versions of the secret at the destination.

A move is a copy followed by a delete of the source, so it can only be asked
for where the delete half of it is possible. Moving one key off an older
version is not: that version cannot be rewritten to leave the key out. Use
safe copy where the source is to stay as it is.

Moving an older version onto its own secret, as in safe move secret/x^1 secret/x,
makes it the latest version and deletes it where it was.
`}, c.cmdMove)

	r.Dispatch("copy", &Help{
		Summary: "Copy a secret from one path to another",
		Usage:   "safe copy [-rfd] OLD-PATH NEW-PATH",
		Type:    DestructiveCommand,
		Description: `
Specifying the --deep (-d) flag will cause all versions, including the deleted ones, to be
grabbed from the source and overwrite all versions of the secret at the destination.
`}, c.cmdCopy)

	r.Dispatch("gen", &Help{
		Summary: "Generate a random password",
		Usage:   "safe gen [LENGTH] PATH:KEY [PATH:KEY ...]",
		Type:    DestructiveCommand,
		Description: `
LENGTH defaults to 64 characters, and can be given either as the first
argument or with -l.  It has to be at least one; a password of no characters
is refused rather than stored as an empty value.

A secret and the key to write the password to can be named as PATH:KEY, or as
two arguments, PATH KEY.  The two forms can be mixed.  The whole list is read
before the first password is generated, so an argument that cannot be used
stops the command with nothing written.

The following options are recognized:

  -l, --length  Specify the length of the random string to generate
  -p, --policy  Specify a regex character grouping for limiting characters used
                to generate the password (e.g --policy a-z0-9).  It goes
                inside a character class, so it has to be one, and it has to
                keep at least one printable character; a policy that does
                neither is refused.
`,
	}, c.cmdGen)

	r.Dispatch("uuid", &Help{
		Summary:     "Generate a new UUIDv4",
		Usage:       "safe uuid PATH[:KEY]",
		Type:        DestructiveCommand,
		Description: ``,
	}, c.cmdUuid)

	r.Dispatch("option", &Help{
		Summary: "View or edit global safe CLI options",
		Usage:   "safe option [optionname=value]",
		Type:    AdministrativeCommand,
		Description: `
Currently available options are:

@G{manage_vault_token}    If set to true, then when logging in or switching targets,
                      the '.vault-token' file in your $HOME directory that the Vault CLI uses will be
                      updated.
`,
	}, c.cmdOption)

	r.Dispatch("ssh", &Help{
		Summary: "Generate one or more new SSH RSA keypair(s)",
		Usage:   "safe ssh [NBITS] PATH [PATH ...]",
		Type:    DestructiveCommand,
		Description: `
For each PATH given, a new SSH RSA public/private keypair will be generated,
with a key strength of NBITS (which defaults to 2048).  The private keys will
be stored under the 'private' name, as a PEM-encoded RSA private key, and the
public key, formatted for use in an SSH authorized_keys file, under 'public'.
`,
	}, c.cmdSsh)

	r.Dispatch("rsa", &Help{
		Summary: "Generate a new RSA keypair",
		Usage:   "safe rsa [NBITS] PATH [PATH ...]",
		Type:    DestructiveCommand,
		Description: `
For each PATH given, a new RSA public/private keypair will be generated with a,
key strength of NBITS (which defaults to 2048).  The private keys will be stored
under the 'private' name, and the public key under the 'public' name.  Both will
be PEM-encoded.
`,
	}, c.cmdRsa)

	r.Dispatch("dhparam", &Help{
		Summary: "Generate Diffie-Helman key exchange parameters",
		Usage:   "safe dhparam [NBITS] PATH [PATH ...]",
		Type:    DestructiveCommand,
		Description: `
NBITS defaults to 2048, and has to be 1024, 2048, or 4096.

For each PATH given, a parameter set is generated and stored under the
'dhparam-pem' name.  Every path is read before the first set is generated,
since generating one takes a while.
`,
	}, c.cmdDhparam)

	r.Dispatch("prompt", &Help{
		Summary: "Print a prompt (useful for scripting safe command sets)",
		Usage:   "safe prompt Your Message Here:",
		Type:    NonDestructiveCommand,
	}, c.cmdPrompt)

	r.Dispatch("vault", &Help{
		Summary: "Run arbitrary Vault (or OpenBao) CLI commands against the current target",
		Usage:   "safe vault ...",
		Type:    DestructiveCommand,
		Description: `
Passes its arguments through to the engine's own CLI -- the vault
binary, or bao, which kept the same command surface when OpenBao
forked from Vault. The engine is picked the same way 'safe local'
picks one: SAFE_ENGINE if set, otherwise the first of vault, bao
found on PATH. There is no --engine flag here, since every argument
after 'vault' belongs to the engine itself.
`,
	}, c.cmdVault)

	r.Dispatch("rekey", &Help{
		Summary: "Re-key your Vault with new unseal keys",
		Usage:   "safe rekey [--gpg email@address ...] [--keys #] [--threshold #]",
		Type:    DestructiveCommand,
		Description: `
Rekeys Vault with new unseal keys. This will require a quorum
of existing unseal keys to accomplish. This command can be used
to change the nubmer of unseal keys being generated via --keys,
as well as the number of keys required to unseal the Vault via
--threshold.

If --gpg flags are provided, they will be used to look up in the
local GPG keyring public keys to give Vault for encrypting the new
unseal keys (one pubkey per unseal key). Output will have the
encrypted unseal keys, matched up with the email address associated
with the public key that it was encrypted with. Additionally, a
backup of the encrypted unseal keys is located at sys/rekey/backup
in Vault.

If no --gpg flags are provided, the output will include the raw
unseal keys, and should be treated accordingly.

By default, the new seal keys will also be stored in the Vault itself,
unless you specify the --no-persist flag.  They will be written to
secret/vault/seal/keys, as key1, key2, ... keyN.
`,
	}, c.cmdRekey)

	r.Dispatch("fmt", &Help{
		Summary: "Reformat an existing name/value pair, into a new name",
		Usage:   "safe fmt [OPTIONS] FORMAT PATH OLD-NAME NEW-NAME",
		Type:    DestructiveCommand,
		Description: `
Take the value stored at PATH/OLD-NAME, format it a different way, and
then save it at PATH/NEW-NAME.  This can be useful for generating a new
password (via 'safe gen') and then crypt'ing it for use in /etc/shadow,
using the 'crypt-sha512' format.

Supported formats:

    base64          Base64 encodes the value
    bcrypt          Salt and hash the value, using bcrypt (Blowfish, in crypt format).
    crypt-md5       Salt and hash the value, using MD5, in crypt format (legacy).
    crypt-sha256    Salt and hash the value, using SHA-256, in crypt format.
    crypt-sha512    Salt and hash the value, using SHA-512, in crypt format.

The following OPTIONS are recognized:

  --cost N          Work factor for the bcrypt format.  Defaults to 12; the
                    minimum is 10, the bcrypt library's own default.  Hashing
                    time grows ~4x for every +2, so choose with care: cost 14
                    takes ~4x as long as the default, cost 16 ~16x.

`,
	}, c.cmdFmt)

	r.Dispatch("curl", &Help{
		Summary: "Issue arbitrary HTTP requests to the current Vault (for diagnostics)",
		Usage:   "safe curl [OPTIONS] METHOD REL-URI [DATA]",
		Type:    DestructiveCommand,
		Description: `
This is a debugging and diagnostics tool.  You should not need to use
'safe curl' for normal operation or interaction with a Vault.

The following OPTIONS are recognized:

  --data-only         Show only the response body, hiding the response headers.

METHOD must be one of GET, LIST, POST, PUT, PATCH, DELETE, HEAD or OPTIONS.
Given on its own, without a REL-URI to ask for, it is an error.

REL-URI names the resource you wish to access, and does @B{not} carry the
@C{/v1} that every Vault API path begins with: safe adds it for you.  Ask for
@C{/sys/health}, not @C{/v1/sys/health}, which reaches @C{/v1/v1/sys/health} and is
not there.

DATA should be a JSON string, since almost all of the Vault API handlers
deal exclusively in JSON payloads.  GET requests should not have DATA.
Query string parameters should be appended to REL-URI, instead of being
sent as DATA.

A response the Vault refused is printed as it arrived, and safe exits
non-zero for it.
`,
	}, c.cmdCurl)

	r.Dispatch("x509", &Help{
		Summary: "Issue / Revoke X.509 Certificates and Certificate Authorities",
		Usage:   "safe x509 <command> [OPTIONS]",
		Type:    HiddenCommand,
		Description: `
x509 provides a handful of sub-commands for issuing, signing and revoking
SSL/TLS X.509 Certificates.  It does not utilize the pki Vault backend;
instead, all certificates and RSA keys are generated by the CLI itself,
and stored wherever you tell it to.

Here are the supported commands:

  @G{x509 issue} [OPTIONS] path/to/store/cert/in

    Issues a new X.509 certificate, which can be either self-signed,
    or signed by another CA certificate, elsewhere in the Vault.
    You can control the subject name, alternate names (DNS, email and
    IP addresses), Key Usage, Extended Key Usage, and TTL/expiry.


  @G{x509 revoke} [OPTIONS] path/to/cert

    Revokes an X.509 certificate that was issued by one of our CAs.


  @G{x509 crl} [OPTIONS] path/to/ca

    Manages a certificate revocation list, primarily to renew it
    (resigning it for freshness / liveness).


  @G{x509 validate} [OPTIONS] path/to/cert

    Validate a certificate in the Vault, checking to make sure that
    its private and public keys match, checking CA signatories,
    expiration, name applicability, etc.

  @G{x509 show} path/to/cert [path/to/other/cert ...]

    Print out a human-readable description of the certificate,
    including its subject name, issuer (CA), expiration and lifetime,
    and what domains, email addresses, and IP addresses it represents.

  @G{x509 reissue} [OPTIONS] path/to/certificate

    Regenerate the certificate and key at the given path.

  @G{x509 renew} [OPTIONS] path/to/certificate

    Renew the certificate at the given path
`,
	}, c.cmdX509)

	r.Dispatch("x509 validate", &Help{
		Summary: "Validate an X.509 Certificate / Private Key",
		Usage:   "safe x509 validate [OPTIONS} path/to/certificate/or/ca",
		Type:    NonDestructiveCommand,
		Description: `
Certificate validation can be checked in many ways, and this utility
provides most of them, including:

  - Certificate matches private key (default)
  - Certificate was signed by a given CA (--signed-by x)
  - Certificate is not revoked by its CA (--not-revoked)
  - Certificate is not expired (--not-expired)
  - Certificate is valid for a given name / IP / email address (--for)
  - RSA Private Key strength,in bits (--bits)

If any of the selected validations fails, safe will immediately exit
with a non-zero exit code to signal failure.  This can be used in scripts
to check certificates and alter behavior depending on their validity.

If the validations pass, safe will continue on to execute subsequent
sub-commands.

For revocation and expiry checks there are both positive validations (i.e.
this certificate *is* expired) and negative validations (not revoked).
This approach allows you to validate that the certificate you revoked is
actually revoked, while still validating that the certificate and key match,
CA signing constraints, etc.

The following options are recognized:

  -A, --ca            Check that this is a Certificate Authority, with the
                      ability to sign other certifictes.

  -i, --signed-by X   The path to the CA that signed this certificate.
                      safe will check that the CA is the one who signed
                      the certificate, and that the signature is valid.
                      Only the CA's certificate is read, so an authority
                      whose private key is kept elsewhere still works.
                      A revocation check additionally requires that the
                      path name a certificate authority.

  -R, --not-revoked   Verify that the certificate has not been revoked
                      by its signing CA.  This makes little sense with
                      self-signed certificates.  Requires the --signed-by
                      option to be specified.

  -r, --revoked       The opposite of --not-revoked; Verify that the CA
                      has revoked the certificate.  Requires --signed-by.

  -E, --not-expired   Check that the certificate is still valid, according
                      to its NotBefore / NotAfter values.

  -e, --expired       Check that the certificate is either not yet valid,
                      or is no longer valid.

  -n, --for N         Check a name / IP / email address against the
                      subject alternate names (of the correct type),
                      to see if the certificate was issued for this name.
                      The CN is not considered.
                      This can be specified multiple times, in which case
                      all checks must pass for safe to exit zero.

  -b, --bits N        Check that the private key for this certificate
                      has the specified key size (in bits).  This can be
                      specified more than once, in which case any match
                      will pass validation.  For ECDSA keys this is the
                      curve size (256, 384, or 521); for Ed25519 it is
                      always 256.
`,
	}, c.cmdX509Validate)

	r.Dispatch("x509 issue", &Help{
		Summary: "Issue X.509 Certificates and Certificate Authorities",
		Usage:   "safe x509 issue [OPTIONS] --name cn.example.com path/to/certificate [more/paths ...]",
		Type:    DestructiveCommand,
		Description: `
Issue one or more new X.509 Certificates

Each path given receives its own certificate with its own freshly
generated key.  All of them carry the same --name SAN set, and when
--subject is not given each certificate's subject defaults to a CN of
its path's basename (a single path keeps the older default of the
first --name).  With --signed-by, the signing CA is read and written
once for the whole batch: its serial counter advances once past every
certificate issued and its revocation list is re-signed once.

The following options are recognized:

  -A, --ca            This certificate is a CA, and can
                      sign other certificates.

  -s, --subject       The subject name for this certificate.
                      i.e. /cn=www.example.com/c=us/st=ny...
                      If not specified, the first '--name'
                      will be used as a lone CN=... for a single
                      path, and each path's basename for several.
                      Specifying it with several paths stamps the
                      same subject on every certificate, and warns.

  -i, --signed-by     Path in the Vault where the CA certificate
                      (and signing key) can be found.
                      Without this option, 'x509 issue' creates
                      self-signed certificates.
                      The path must hold a certificate authority,
                      and cannot be any path a new certificate
                      is written to: issuing writes the signing CA
                      back, then writes each new certificate over
                      whatever was there.

  -n, --name          Subject Alternate Name(s) for this
                      certificate.  These can be domain names,
                      IP addresses or email address -- safe will
                      figure out how to properly encode them.
                      Can (and probably should) be specified
                      more than once.

      --type          The key algorithm: 'rsa' (default), 'ec'
                      (ECDSA), or 'ed25519'.
                      An RSA-4096 key costs seconds of CPU to
                      generate; --type ec and --type ed25519 are
                      the fast options, arriving in microseconds.

  -b, --bits N        RSA key strength, in bits.  The only valid
                      arguments are 1024 (highly discouraged),
                      2048 and 4096.  Defaults to 4096.  Only
                      applies to '--type rsa'.

      --curve         The ECDSA curve: 'p256' (default), 'p384',
                      or 'p521'.  Only applies to '--type ec'.

  -t, --ttl           How long the new certificate will be valid
                      for.  Specified in units h (hours), m (months)
                      d (days) or y (years).  1m = 30d and 1y = 365d
                      Defaults to 10y for CA certificates and 2y otherwise.

  -u, --key-usage     An x509 key usage or extended key usage. Can be specified
                      once for each desired usage. Valid key usage values are:
                      'digital_signature', 'non_repudiation', 'key_encipherment',
                      'data_encipherment', 'key_agreement', 'key_cert_sign',
                      'crl_sign', 'encipher_only', or 'decipher_only'. Valid
                      extended key usages are 'client_auth', 'server_auth', 'code_signing',
                      'email_protection', or 'timestamping'. The default extended
                      key usages are 'server_auth' and 'client_auth'. CA certs
                      will additionally have the default key usages of key_cert_sign
                      and crl_sign. Specifying any key usages manually will override
                      all of these defaults. To specify no key usages, add 'no' as the
                      only key usage.

  -l, --sig-algorithm The algorithm that the certificate will be signed
                      with. It has to suit the signing key, which is
                      the CA's, or the certificate's own if it is
                      self-signed. Valid values are sha1-rsa,
                      sha256-rsa, sha384-rsa, sha512-rsa, sha256-rsapss,
                      sha384-rsapss, and sha512-rsapss for an RSA key,
                      ecdsa-sha1, ecdsa-sha256, ecdsa-sha384, and
                      ecdsa-sha512 for an ECDSA key, and ed25519 for an
                      Ed25519 key. Defaults to sha512-rsa for an RSA
                      key, to the ECDSA algorithm that matches the curve
                      for an ECDSA key, and to ed25519 for an Ed25519 key.
`,
	}, c.cmdX509Issue)

	r.Dispatch("x509 reissue", &Help{
		Summary: "Reissue X.509 Certificates and Certificate Authorities",
		Usage:   "safe x509 reissue [OPTIONS] path/to/certificate",
		Type:    DestructiveCommand,
		Description: `
Reissues an X.509 Certificate with a new key.

The following options are recognized:

  -s, --subject       The subject name for this certificate.
                      i.e. /cn=www.example.com/c=us/st=ny...
                      Unlike in x509 issue, the subject will not automatically
                      take the first SAN - if you want to update it, you will
											need to specify this flag explicitly. Use caution when
                      changing the subject of a CA cert, as it will
                      invalidate the chain of trust between the CA and
                      certificates it has signed for many client implementations.

  -n, --name          Subject Alternate Name(s) for this
                      certificate.  These can be domain names,
                      IP addresses or email address -- safe will
                      figure out how to properly encode them.
                      Can (and probably should) be specified
											more than once. This flag will not append additional SANs,
											it will act as an exhaustive list in the same way that
                      it would for a new issue command.

      --type          The key algorithm: 'rsa', 'ec' (ECDSA), or
                      'ed25519'.  Defaults to the existing
                      certificate's key algorithm.
                      Reissue preserves the existing key's type and
                      parameters unless --type/--bits/--curve
                      override them, so an RSA-4096 certificate
                      pays seconds of key generation on every
                      reissue; --type ec and --type ed25519 are
                      the fast options, arriving in microseconds.

  -b, --bits  N       RSA key strength, in bits.  The only valid
                      arguments are 1024 (highly discouraged),
                      2048 and 4096.  Defaults to the last value used
                      to (re)issue the certificate.  Only applies to
                      '--type rsa'.

      --curve         The ECDSA curve: 'p256', 'p384', or 'p521'.
                      Only applies to '--type ec'.  Defaults to the
                      existing certificate's curve.

  -i, --signed-by     Path in the Vault where the CA certificate
                      (and signing key) can be found.  The path must
                      hold a certificate authority.  Naming one here
                      moves the certificate to it, so it does not
                      have to be the CA that signed it originally.
                      If this is not provided, a sibling secret named
                      'ca' is used, and that one does have to be the
                      CA that signed the certificate, since it is a
                      guess rather than an instruction.  A certificate
                      that signed itself signs itself again, and no
                      sibling is looked for.

  -t, --ttl           How long the new certificate will be valid
                      for.  Specified in units h (hours), m (months)
                      d (days) or y (years).  1m = 30d and 1y = 365d
                      Defaults to the last TTL used to issue or renew
                      the certificate.

  -u, --key-usage     An x509 key usage or extended key usage. Can be specified
                      once for each desired usage. Valid key usage values are:
                      'digital_signature', 'non_repudiation', 'key_encipherment',
                      'data_encipherment', 'key_agreement', 'key_cert_sign',
                      'crl_sign', 'encipher_only', or 'decipher_only'. Valid
                      extended key usages are 'client_auth', 'server_auth', 'code_signing',
                      'email_protection', or 'timestamping'. The default extended
                      key usages are 'server_auth' and 'client_auth'. CA certs
                      will additionally have the default key usages of key_cert_sign
                      and crl_sign. Specifying any key usages manually will override
                      all of these defaults. To specify no key usages, add 'no' as the
											only key usage.

  -l, --sig-algorithm The algorithm that the certificate will be signed
                      with. It has to suit the signing key, which is
                      the CA's, or the certificate's own if it is
                      self-signed. Valid values are sha1-rsa,
                      sha256-rsa, sha384-rsa, sha512-rsa, sha256-rsapss,
                      sha384-rsapss, and sha512-rsapss for an RSA key,
                      ecdsa-sha1, ecdsa-sha256, ecdsa-sha384, and
                      ecdsa-sha512 for an ECDSA key, and ed25519 for an
                      Ed25519 key. Defaults to sha512-rsa for an RSA
                      key, to the ECDSA algorithm that matches the curve
                      for an ECDSA key, and to ed25519 for an Ed25519 key.
`,
	}, c.cmdX509Reissue)

	r.Dispatch("x509 renew", &Help{
		Summary: "Renew X.509 Certificates and Certificate Authorities",
		Usage:   "safe x509 renew [OPTIONS] path/to/certificate",
		Type:    DestructiveCommand,
		Description: `
Renew an X.509 Certificate with existing key

The following options are recognized:
  -s, --subject       The subject name for this certificate.
                      i.e. /cn=www.example.com/c=us/st=ny...
                      Unlike in x509 issue, the subject will not automatically
                      take the first SAN - if you want to update it, you will
                      need to specify this flag explicitly. Use caution when
                      changing the subject of a CA cert, as it will
                      invalidate the chain of trust between the CA and
                      certificates it has signed for many client implementations.

  -n, --name          Subject Alternate Name(s) for this
                      certificate.  These can be domain names,
                      IP addresses or email address -- safe will
                      figure out how to properly encode them.
                      Can (and probably should) be specified
                      more than once. This flag will not append additional SANs,
                      it will act as an exhaustive list in the same way that
                      it would for a new issue command.

  -i, --signed-by   	Path in the Vault where the CA certificate
                      (and signing key) can be found.  The path must
                      hold a certificate authority.  Naming one here
                      moves the certificate to it, so it does not
                      have to be the CA that signed it originally.
                      If this is not provided, a sibling secret named
                      'ca' is used, and that one does have to be the
                      CA that signed the certificate, since it is a
                      guess rather than an instruction.  A certificate
                      that signed itself signs itself again, and no
                      sibling is looked for.

  -t, --ttl           How long the new certificate will be valid
                      for.  Specified in units h (hours), m (months)
                      d (days) or y (years).  1m = 30d and 1y = 365d
                      Defaults to the last TTL used to issue or renew
                      the certificate.

  -u, --key-usage     An x509 key usage or extended key usage. Can be specified
                      once for each desired usage. Valid key usage values are:
                      'digital_signature', 'non_repudiation', 'key_encipherment',
                      'data_encipherment', 'key_agreement', 'key_cert_sign',
                      'crl_sign', 'encipher_only', or 'decipher_only'. Valid
                      extended key usages are 'client_auth', 'server_auth', 'code_signing',
                      'email_protection', or 'timestamping'. The default extended
                      key usages are 'server_auth' and 'client_auth'. CA certs
                      will additionally have the default key usages of key_cert_sign
                      and crl_sign. Specifying any key usages manually will override
                      all of these defaults. To specify no key usages, add 'no' as the
											only key usage.

  -l, --sig-algorithm The algorithm that the certificate will be signed
                      with. It has to suit the signing key, which is
                      the CA's, or the certificate's own if it is
                      self-signed. Valid values are sha1-rsa,
                      sha256-rsa, sha384-rsa, sha512-rsa, sha256-rsapss,
                      sha384-rsapss, and sha512-rsapss for an RSA key,
                      ecdsa-sha1, ecdsa-sha256, ecdsa-sha384, and
                      ecdsa-sha512 for an ECDSA key, and ed25519 for an
                      Ed25519 key. Defaults to sha512-rsa for an RSA
                      key, to the ECDSA algorithm that matches the curve
                      for an ECDSA key, and to ed25519 for an Ed25519 key.
`,
	}, c.cmdX509Renew)

	r.Dispatch("x509 revoke", &Help{
		Summary: "Revoke X.509 Certificates and Certificate Authorities",
		Usage:   "safe x509 revoke [OPTIONS] path/to/certificate",
		Type:    DestructiveCommand,
		Description: `
Revoke an X.509 Certificate via its Certificate Authority

The certificate's serial number is appended to the CA's revocation
list, and the CA is signed and written back, so the CA's private key
must be in the Vault.

A serial number only identifies a certificate within the authority
that issued it, and safe numbers the certificates each of its CAs
issues from one.  Revoking a certificate against a CA that did not
sign it would therefore revoke one of that CA's own certificates
instead, so safe checks the signature first and refuses.

The following options are recognized:

  -i, --signed-by   Path in the Vault where the CA certificate that
                    signed the certificate to revoke resides.
`,
	}, c.cmdX509Revoke)

	r.Dispatch("x509 show", &Help{
		Summary: "Show the details of an X.509 Certificate",
		Usage:   "safe x509 show path [path ...]",
		Type:    NonDestructiveCommand,
		Description: `
When dealing with lots of different X.509 Certificates, it is important
to be able to identify what lives at each path in the vault.  This command
prints out information about a certificate, including:

  - Who issued it?
  - Is it a Certificate Authority?
  - What names / IPs is it valid for?
  - When does it expire?

Only the certificate is read, so a path that holds no private key can
still be shown.

Each path is reported in turn.  A path that holds no certificate, or that
cannot be read, is reported as such and the paths after it are still
shown; the command exits non-zero if any path could not be shown.

`,
	}, c.cmdX509Show)

	r.Dispatch("x509 crl", &Help{
		Summary: "Manage a X.509 Certificate Authority Revocation List",
		Usage:   "safe x509 crl --renew path",
		Type:    DestructiveCommand,
		Description: `
Each X.509 Certificate Authority (especially those generated by
'safe x509 issue --ca') carries with a list of certificates it has revoked,
by certificate serial number.  This command lets you manage that CRL.

Each CRL safe publishes is numbered above the one before it, as
RFC 5280 requires, so a relying party can tell which of two it should
keep.  Every write of the CA publishes one, whether or not the list
of revoked certificates changed.

Currently, only the --renew option is supported, and it is required:

  --renew           Sign and update the validity dates of the CRL,
                    without modifying the list of revoked certificates.
`,
	}, c.cmdX509Crl)

	return r
}

func Main(version, buildTime, gitCommit string) {
	Version = version
	BuildTime = buildTime
	GitCommit = gitCommit

	var opt Options
	opt.Gen.Policy = "a-zA-Z0-9"

	opt.Clobber = true

	opt.Init.Persist = true
	opt.Rekey.Persist = true

	//go-cli only overwrites this from a literal --cost on the command
	// line, so pre-seeding it with the real default (rather than leaving
	// it at the int zero value) is what makes an explicit --cost 0
	// distinguishable from the flag never being given: 0 fails the
	// minimum check below either way, but the unset case now reads 12
	// rather than a value nobody asked for.
	opt.Fmt.Cost = vault.DefaultBcryptCost

	Signals()

	r := newRegisteredRunner(&opt)

	env.Override(&opt)
	p, err := gocli.NewParser(&opt, os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! %s}\n", err)
		os.Exit(1)
	}

	if opt.Version {
		_ = r.Execute("version")
		return
	}
	if opt.Help { //-h was given as a global arg
		_ = r.Execute("help")
		return
	}

	restoreTargetEnv := envRestorer("VAULT_CACERT", "VAULT_NAMESPACE")
	for p.Next() {
		opt.SkipIfExists = !opt.Clobber

		if opt.Version {
			_ = r.Execute("version")
			return
		}

		if p.Command == "" { //No recognized command was found
			//A word safe has no command for is a mistake to report, and the
			// word itself is the useful half of the report. Printing the whole
			// listing said nothing about which word was wrong, and the run
			// ended in success, so a mistyped command in a script read as one
			// that had done its work.
			if len(p.Args) > 0 {
				_, _ = fmt.Fprintf(os.Stderr, "@R{!! unrecognized command '%s'}\n", p.Args[0])
				_, _ = fmt.Fprintf(os.Stderr, "Try 'safe commands' for a list of valid commands\n")
				rc.Cleanup()
				os.Exit(1)
			}
			_ = r.Execute("help")
			return
		}

		if opt.Help { // -h or --help was given after a command
			_ = r.Execute("help", p.Command)
			continue
		}

		restoreTargetEnv()
		_ = os.Unsetenv("VAULT_SKIP_VERIFY")
		_ = os.Unsetenv("SAFE_SKIP_VERIFY")
		if opt.Insecure {
			_ = os.Setenv("VAULT_SKIP_VERIFY", "1")
			_ = os.Setenv("SAFE_SKIP_VERIFY", "1")
		}

		err = r.Execute(p.Command, p.Args...)
		rc.Cleanup()
		if err != nil {
			var usageErr *UsageError
			if errors.As(err, &usageErr) {
				r.PrintUsage(os.Stderr, usageErr.Topic)
			} else if strings.HasPrefix(err.Error(), "USAGE") {
				_, _ = fmt.Fprintf(os.Stderr, "@Y{%s}\n", err)
			} else {
				_, _ = fmt.Fprintf(os.Stderr, "@R{!! %s}\n", err)
			}
			os.Exit(1)
		}
	}

	//An option that does not parse ends the loop with no command set, the
	// same as no args at all, so it has to be reported before that is taken
	// for a request for help.
	if err = p.Error(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "@R{!! %s}\n", optionError(os.Args[1:], err))
		os.Exit(1)
	}

	//If there were no args given, the above loop that would try to give help
	// doesn't execute at all, so we catch it here.
	if p.Command == "" {
		_ = r.Execute("help")
	}
}

// envRestorer records the named environment variables and returns a function
// that puts them back. Applying a target sets the CA certificate and the
// namespace only when the target has them, so without this a chained command
// for another target would go out with those of the one before it. The token is
// not among them, because a command may leave a new one for the next to use.
func envRestorer(names ...string) func() {
	values := make(map[string]string, len(names))
	for _, name := range names {
		if value, set := os.LookupEnv(name); set {
			values[name] = value
		}
	}
	return func() {
		for _, name := range names {
			if value, set := values[name]; set {
				_ = os.Setenv(name, value)
				continue
			}
			_ = os.Unsetenv(name)
		}
	}
}

func recursively(cmd string, args ...string) bool {
	y := prompt.Normal("Recursively @R{%s} @C{%s} @Y{(y/n)} ", cmd, strings.Join(args, " "))
	y = strings.TrimSpace(y)
	return y == "y" || y == "yes"
}

// For versions of safe 0.10+
// Older versions just use a map[string]map[string]string
type exportFormat struct {
	ExportVersion uint `json:"export_version"`
	//map from path string to map from version number to version info
	Data               map[string]exportSecret `json:"data"`
	RequiresVersioning map[string]bool         `json:"requires_versioning"`
}

type exportSecret struct {
	FirstVersion uint            `json:"first,omitempty"`
	Versions     []exportVersion `json:"versions"`
}

type exportVersion struct {
	Deleted   bool              `json:"deleted,omitempty"`
	Destroyed bool              `json:"destroyed,omitempty"`
	Value     map[string]string `json:"value,omitempty"`
}

// exportFormatV3 is exportFormat for an export holding some value that is
// not a string: an object, list, number, boolean, or null, which Vault
// keeps for a secret written by anything other than safe. It is the v2
// shape, history and all, with each value carried as the JSON it was read
// as. Export writes it only with --typed, and safe before v3 refuses it as
// an unknown format instead of importing those values as strings.
type exportFormatV3 struct {
	ExportVersion      uint                      `json:"export_version"`
	Data               map[string]exportSecretV3 `json:"data"`
	RequiresVersioning map[string]bool           `json:"requires_versioning"`
}

type exportSecretV3 struct {
	FirstVersion uint              `json:"first,omitempty"`
	Versions     []exportVersionV3 `json:"versions"`
}

// exportVersionV3 is exportVersion with Value holding a JSON object whose
// values may be of any JSON type.
type exportVersionV3 struct {
	Deleted   bool            `json:"deleted,omitempty"`
	Destroyed bool            `json:"destroyed,omitempty"`
	Value     json.RawMessage `json:"value,omitempty"`
}
