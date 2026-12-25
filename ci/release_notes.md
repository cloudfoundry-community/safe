# Behavior Changes That May Affect Scripts

## New failures and refusals

* **An export that could not read everything now exits 1.** When the token was refused a secret, `safe export` wrote it as empty or left it out, and then exited 0. It still writes what it can, but it now reports how much it could not read, so check the exit status before you trust a backup.

* **Options that don't parse and mistyped `x509` subcommands are now errors.** An unknown option or a bad value used to print the command list on stdout and exit 0, so `safe export --al > backup` left help text in the backup file. A typo such as `safe x509 isue` also exited 0 after printing help. Both now report the problem on stderr and exit 1.

* **Values and key names that aren't valid UTF-8 are refused.** Vault stores JSON strings, so `safe` used to replace the bad bytes and report success. `set`, the prompts, `key@FILE`, `key@-`, and `import` now refuse such input, and we suggest encoding binary data with base64.

* **Redirects that would turn a write into a read are refused.** Behind a load balancer that answers with a 301, 302, or 303, `safe set` and `safe rm` could report success without changing anything. They now fail and name the redirect target, while redirected reads and 307 or 308 redirects are still followed.

* **Moves that would destroy their own source are refused.** Moving a secret onto itself, or a tree onto paths that are also its sources, deleted data and exited 0. Those moves now fail before anything is written, and so do a deep copy of a secret onto itself and a recursive copy of a tree onto the same path. On KV v2, `safe mv x^1 x` still works.

* **Copies and imports refuse to start when they would lose data.** A copy fails if it can't read its source, if it would put a version history on a KV v1 mount, or if Vault says the token can't write what a deep copy is about to wipe. An import that replaces a history makes the same last two checks.

* **`--no-clobber` is stricter about what it can't see.** A recursive copy or move now fails if `safe` can't inspect part of the destination. A deep copy onto a deleted secret is now declined, because it would wipe versions that you could still undelete, while a shallow recursive copy onto one is now allowed.

* **`rm -r` reports what it could not see.** It used to skip the parts of a tree that the token couldn't list and then exit 0. It still deletes what it can reach, but it now exits non-zero, and `--force` doesn't hide that.

* **`rm` tries every path you give it.** It used to stop at the first failure without saying that the later paths were untouched. It now attempts all of them, which can delete more than before, and reports each failure. With `-r`, it asks all of its questions before the first delete.

* **`safe unseal` exits non-zero when a node stays sealed.** A repeated unseal key makes no progress, but `safe` used to exit 0 anyway. With Strongbox on, it also tries every node before it reports the ones that failed, and an uninitialized Vault is now reported as such.

* **Several commands no longer treat a mistake or a refusal as success.** `safe auth token` rejects an empty token instead of overwriting your saved one, and `safe revert` rejects version 0. `get --keys` with several paths fails on a path it isn't allowed to read, and `get` refuses to show two versions of one secret at once, because it used to merge them.

* **`gen`, `ssh`, `rsa`, and `dhparam` refuse an oversized key size.** A number too large to be a size was taken as a path, so `safe rsa 65536 secret/x` replaced the key at `secret/x` with a new 2048-bit one.

* **Two errors that looked like a missing secret now say what is wrong.** A write under a mount that doesn't exist now names the missing mount, and `--force` no longer hides it. `rm -f` on a folder with a colon or a caret in its name is now refused, as it is for any other folder, instead of exiting 0 without deleting anything.

* **A failed write of output is now an error.** `get`, `export`, and `curl` could leave a truncated file on a full disk and still exit 0.

## Changes in what gets written or printed

* **`export -d` writes the version 2 format when it includes a deleted version.** The version 1 format can't record that state, so importing such a file brought deleted secrets back to life. If another tool reads your `export -d` output, make sure it can read version 2. Exports of live secrets keep the format they had.

* **`import` keeps the history when a file holds one version of a secret.** It used to destroy every version at the path first. It now writes that version on top, and then deletes or destroys it if the file says so. A file with several versions of a secret, or an import with `-s`, still replaces the history.

* **`import` no longer deletes a secret it has nothing to write for.** A secret with no keys, such as one that export could not read, used to delete the live secret at that path. The same happened to a history when `-I` or `-i` ignored every version. `safe` now leaves the destination alone and warns on stderr, and it rejects a file with a null secret before writing anything.

* **Chained commands behave as written.** `safe exists a -- set b x=y` now runs the `set` when `a` exists. A command for one target also no longer inherits the namespace or CA certificate of the target before it.

* **Some arguments and paths now resolve correctly.** `cert@a=b.pem` reads the file `a=b.pem` when that file exists. Extra slashes at the ends of a path are trimmed, and a recursive copy from `/` now puts a slash where it belongs.

* **Piped input is no longer lost after a prompt.** A command such as `safe set secret/x pw other@-` could store an empty value for `other`.

* **`get`, `export`, and `curl` print your data unaltered.** When output was not a terminal, `safe` stripped anything that looked like a color code, including codes inside your values. `safe get` also now quotes a few keys and strings that other YAML parsers could not read back correctly.

* **Some writes and messages described later have changed too.** Renewing and reissuing certificates now write different content, `safe local` prints a new seal key to stderr as soon as it has one, and SSH proxy errors have moved to stderr.

# Data Safety

* **Concurrent changes are no longer overwritten.** Copying or moving a single key, and reverting a secret, now write with check-and-set on KV v2 and retry when another client got there first. A move that `--no-clobber` declined also keeps its source.

* **Deleted versions stay deleted.** `export -d` and `revert -d` undelete a version briefly in order to read it, and a failure could leave it readable. They now delete it again however the command ends, and they tell you if that fails.

* **Secrets on a mount with `delete_version_after` are no longer mistaken for deleted ones.** Vault gives every version on such a mount a deletion time in the future, and `safe` took that to mean the version was already gone. `safe versions` listed live versions as deleted, and `cp` and `rm` refused to work on them. We fixed this by updating the `vaultkv` library to v0.7.3.

* **Unusual paths work again.** `export`, `tree`, `cp`, `mv`, and `rm` now handle a folder whose name looks like a version, such as `d^2`. `rm -rD` and `rm -ra` also no longer fail on a folder after deleting everything in it, and `tree` no longer crashes on an empty path in a list.

# Keys and Signals

* **`init`, `rekey`, and `local` show new keys before doing anything that could lose them.** A failed save or reconnect could leave a Vault with unseal keys that nobody had seen. `safe local` now prints the seal key for new file or raft storage to stderr as soon as it exists, even with `--quiet`.

* **A signal can no longer discard keys that are on their way.** If you interrupt `init` or a `rekey` whose keys have all been submitted, `safe` waits a limited time for the answer, shows the keys, and then exits 1. An interrupted `rekey` also saves them unless you passed `--no-persist`, and `safe local` similarly waits until it has shown a new seal key before it shuts down.

* **Interrupting `safe rekey` now cancels it on the server.** The cancel was never sent, and Vault 2 also rejected the form of request that `safe` used. It now names the rekey it wants to cancel, and it tells you when it could not cancel one.

* **Signals clean up reliably.** An early signal can no longer kill `safe` before it restores the terminal, and temporary CA certificate files are now removed when a signal ends the command.

# Certificates

* **Renewing and reissuing keep much more of the certificate.** Other keys stored beside it, such as a passphrase, are no longer deleted when you renew, reissue, sign, or revoke. Extensions such as OCSP must-staple, all name constraints, other kinds of alternative names, and a CA's key identifier for an unchanged key are also preserved.

* **Some things are now deliberately replaced.** `--name` now removes old URI names along with the other names. A certificate that moves to a new CA drops the old CA's CRL, OCSP, and issuer details.

* **Stored chains stay current.** A certificate that was stored with its CA chain now gets the current certificate and chain of the CA that signs it, and `safe` warns on stderr if part of the chain no longer matches.

* **CA bookkeeping is safer.** Renewals no longer undo a revocation or reuse a serial number issued in the meantime. An imported CA with no serial counter now starts at a random number, which avoids duplicate serials, and reissuing a CA through an escaped spelling of its own path no longer breaks its signature.

* **More existing certificates can be managed.** A CA with no key usages can now sign, revoke, and renew, and one whose usages leave out `crl_sign` is refused with the command that adds it. An imported RSA key of an unlisted size, such as 3072 bits, can be reissued, and a certificate can be revoked without its private key.

* **Checks and messages are more accurate.** `validate --for` checks every DNS name, without regard to case. `show` only calls a certificate self-signed when it is, and errors about a rejected signature, a reissued CA, or an unreadable `ca` sibling now give the real reason.

* **Problems are caught earlier.** `issue` validates `--ttl`, `--key-usage`, and `--sig-algorithm` before it generates a key, and its `--no-clobber` check now happens as part of the write. `safe` also warns when a CA is signed by an authority whose path length limit doesn't allow it.

# SSH Proxy

* **Connections that used to fail now work.** `safe` asks the SSH host for a key type that is already in `known_hosts`, so it no longer reports a changed host key by mistake. It also resolves the Vault's name on the bastion first, and falls back to your machine only when that fails.

* **Failures are quieter and safer.** A host that never completes the SSH handshake now times out instead of hanging. SOCKS errors go to stderr instead of stdout, and a malformed proxy URL, including any password in it, is no longer echoed in the error.

# Targets and Configuration

* **Small hand edits to `~/.saferc` are tolerated.** A target with nothing under it no longer crashes `safe targets`, and a missing version line no longer causes the next write to drop every target.

* **Deleting a target removes its managed token.** With `manage_vault_token` on, deleting the current target left a copy of its token in `~/.vault-token`. `safe` now removes that copy, but it leaves alone a token that it didn't put there.

# Output and Help

* **Help and README text now match the commands.** Several pages described options, output, or defaults that didn't exist. `safe import` also now warns on stderr that it ignores any arguments and reads from stdin.
