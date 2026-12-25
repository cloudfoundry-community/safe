package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	fmt "github.com/jhunt/go-ansi"
	gocli "github.com/jhunt/go-cli"

	"github.com/cloudfoundry-community/safe/internal/parallel"
	"github.com/cloudfoundry-community/safe/pkg/rc"
	"github.com/cloudfoundry-community/safe/pkg/vault"
)

// prefetchReads reads every path concurrently into an index-addressed
// slice, so an order-sensitive loop can run sequentially in argument order
// over results that were fetched together. fn always returns nil: per-path
// errors ride in the slice for the sequential loop to report exactly as a
// serial read would have, so EachLimit's fail-fast never triggers. The one
// visible consequence is that every path's read happens even when an
// earlier path's result is going to end the loop.
type prefetched struct {
	s   *vault.Secret
	err error
}

func prefetchReads(v *vault.Vault, paths []string) []prefetched {
	fetches := make([]prefetched, len(paths))
	_ = parallel.EachLimit(context.Background(), paths, parallel.IOLimit(), func(_ context.Context, i int, path string) error {
		s, err := v.Read(path)
		fetches[i] = prefetched{s: s, err: err}
		return nil
	})
	return fetches
}

// warnIfReparenting says so on standard error when the authority a
// certificate is about to be signed under is not the one that issued it.
// Signing under it hands back a certificate carrying an issuer it did not go
// in with, which is the point when --signed-by names a new authority
// deliberately and a surprise when it does not: FindSigningCA refuses a
// guessed sibling that did not issue the certificate by naming --signed-by,
// so following that advice with the refused path lands here. Renewing or
// reissuing under the authority that did issue it -- including one that has
// rotated its key, and a self-signed certificate answering for itself --
// says nothing.
func warnIfReparenting(cert, ca *vault.X509, caPath string) {
	if cert == nil || ca == nil || cert.IssuedBy(ca) {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr,
		"@Y{!!} @C{%s} did not issue this certificate; it moves from @C{%s} to @C{%s}\n",
		caPath, cert.Issuer(), ca.Subject())
}

// warnIfPathTooShort says so on standard error when ca, itself limited to
// signing certificates that are not authorities, is about to sign one that is.
// The result is made as asked, and looks fine until a client is shown
// something it issued.
func warnIfPathTooShort(ca *vault.X509, caPath string) {
	if ca.Certificate.MaxPathLen != 0 || !ca.Certificate.MaxPathLenZero {
		return
	}
	_, _ = fmt.Fprintf(os.Stderr,
		"@Y{!!} @C{%s} has a path length limit of 0; clients will reject certificates issued by any authority it signs\n",
		caPath)
}

func (c *CLI) cmdX509(command string, args ...string) error {
	r := c.r

	//A subcommand that safe has is dispatched to its own handler, so whatever
	// arrives here is a word it has no subcommand for.
	if len(args) > 0 {
		return unknownX509Command(args[0])
	}

	return r.Help(os.Stdout, "x509")
}

func unknownX509Command(word string) error {
	return fmt.Errorf("unrecognized x509 command '%s'; 'safe x509' lists the ones there are", word)
}

// optionError returns what to report for a command line whose options failed to
// parse with err. That is err itself, unless the option follows an x509
// subcommand safe does not have. `safe x509' takes no options of its own, so
// the parser stops at one before anything looks at the word in front of it, and
// that word is the mistake.
func optionError(line []string, err error) error {
	//The parser does not keep what it had read when it stopped. The longest
	// part of the line that does parse ends right before the option.
	for n := len(line) - 1; n > 0; n-- {
		p, perr := gocli.NewParser(&Options{}, line[:n])
		if perr != nil {
			continue
		}
		for p.Next() {
		}
		if p.Error() != nil {
			continue
		}
		if p.Command == "x509" && len(p.Args) > 0 {
			return unknownX509Command(p.Args[0])
		}
		return err
	}
	return err
}

func (c *CLI) cmdX509Validate(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if len(args) < 1 {
		return r.Usage("x509 validate")
	}
	if opt.X509.Validate.SignedBy == "" && opt.X509.Validate.Revoked {
		return r.Usage("x509 validate")
	}
	if opt.X509.Validate.SignedBy == "" && opt.X509.Validate.NotRevoked {
		return r.Usage("x509 validate")
	}

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}
	v := connect(true)

	var ca *vault.X509
	if opt.X509.Validate.SignedBy != "" {
		s, err := v.Read(opt.X509.Validate.SignedBy)
		if err != nil {
			return err
		}
		//Checking a signature and reading a revocation list both need the
		// CA's certificate and neither needs its key, so validating against
		// a CA whose private key is held somewhere else — an offline root,
		// or one belonging to another team — works rather than failing on
		// the missing attribute.
		ca, err = s.X509(false)
		if err != nil {
			return err
		}

		//Only a certificate authority keeps a revocation list, so a
		// revocation check against anything else has no answer to give.
		if opt.X509.Validate.Revoked || opt.X509.Validate.NotRevoked {
			if !ca.IsCA() {
				return fmt.Errorf("%s is not a certificate authority", opt.X509.Validate.SignedBy)
			}
		}
	}

	// The reads are prefetched; the checks below stay sequential in
	// argument order, so which path fails, and with what, is unchanged.
	fetches := prefetchReads(v, args)
	for i, path := range args {
		s, err := fetches[i].s, fetches[i].err
		if err != nil {
			return err
		}
		cert, err := s.X509(true)
		if err != nil {
			return err
		}

		if err = cert.Validate(); err != nil {
			return fmt.Errorf("%s failed validation: %s", path, err)
		}

		if opt.X509.Validate.Bits != nil {
			if err = cert.CheckStrength(opt.X509.Validate.Bits...); err != nil {
				return fmt.Errorf("%s failed strength requirement: %s", path, err)
			}
		}

		if opt.X509.Validate.CA && !cert.IsCA() {
			return fmt.Errorf("%s is not a certificate authority", path)
		}

		if opt.X509.Validate.Revoked && !ca.HasRevoked(cert) {
			return fmt.Errorf("%s has not been revoked by %s", path, opt.X509.Validate.SignedBy)
		}
		if opt.X509.Validate.NotRevoked && ca.HasRevoked(cert) {
			return fmt.Errorf("%s has been revoked by %s", path, opt.X509.Validate.SignedBy)
		}

		if opt.X509.Validate.Expired && !cert.Expired() {
			return fmt.Errorf("%s has not yet expired", path)
		}
		if opt.X509.Validate.NotExpired && cert.Expired() {
			return fmt.Errorf("%s has expired", path)
		}

		if _, err = cert.ValidFor(opt.X509.Validate.Name...); err != nil {
			return err
		}

		if cert.IsCA() {
			if cert.Serial == nil {
				return fmt.Errorf("%s is missing its serial number tracker", path)
			}
			if cert.CRL == nil {
				return fmt.Errorf("%s is missing its certificate revocation list", path)
			}
		}

		if ca != nil { //If --signed-by was specified...
			err = cert.Certificate.CheckSignatureFrom(ca.Certificate)

			if err != nil {
				return fmt.Errorf("%s was not signed by %s: %s", path, opt.X509.Validate.SignedBy, err)
			}
		}

		_, _ = fmt.Printf("@G{%s} checks out.\n", path)
	}

	return nil
}

// issueTarget is one destination of an x509 issue batch: the path as it
// was given on the command line, the subject its certificate will carry,
// and — once built — the certificate itself.
type issueTarget struct {
	arg     string
	subject string
	cert    *vault.X509
}

// pathBasename returns the last segment of arg's canonical secret path --
// the secret component ParsePath resolves it to, backslash escapes
// unescaped and all -- which is what a batch certificate's subject
// defaults to. Canonicalize alone would leave a stray backslash in the
// default, since it never unescapes.
func pathBasename(arg string) string {
	p, _, _ := vault.ParsePath(arg)
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// checkAuthority refuses a certificate that cannot act as the authority at
// path: one that is not a CA, and one whose key usages keep it from signing
// the revocation list that is written along with every change to a CA.
func checkAuthority(ca *vault.X509, path string) error {
	if !ca.IsCA() {
		return fmt.Errorf("%s is not a certificate authority", path)
	}
	if !ca.CanSignCRL() {
		return fmt.Errorf("the key usages of %s do not include crl_sign, which a certificate authority needs to sign its revocation list; add it with `safe x509 renew -u key_cert_sign -u crl_sign %s`",
			path, path)
	}
	return nil
}

// saveOver puts x into s, the secret read from where x is kept, and leaves
// whatever else s holds as it was.
func saveOver(s *vault.Secret, x *vault.X509) error {
	out, err := x.Secret()
	if err != nil {
		return err
	}
	for _, key := range out.Keys() {
		if err := s.Set(key, out.Get(key), false); err != nil {
			return err
		}
	}
	return nil
}

// saveNew saves x at path unless there is a secret there, which it reports as
// taken and leaves alone.
func saveNew(v *vault.Vault, path string, x *vault.X509) (taken bool, err error) {
	out, err := x.Secret()
	if err != nil {
		return false, err
	}
	_, err = v.Update(path, func(_ *vault.Secret, exists bool) (*vault.Secret, bool, error) {
		taken = exists
		return out, !exists, nil
	})
	return taken, err
}

// signCertsUnderCA reserves one serial per certificate from the CA's
// counter, signs each certificate, and saves the CA over s, the secret it was
// parsed from — the counter advanced past the whole batch, the revocation
// list re-signed exactly once. ca must be freshly parsed from the CA's stored
// secret every time this runs: producing the secret advances the CRL
// number through the shared CRL pointer, so a reused X509 would publish a
// double-bumped number. The certificates' keys were generated before this
// ran and stay outside it, so re-running against a freshly re-read CA
// re-signs the same keys with freshly drawn serials.
func signCertsUnderCA(s *vault.Secret, ca *vault.X509, certs []*vault.X509, ttl time.Duration) error {
	//An authority that has no counter yet hands out random serials, exactly
	// as Sign does for it; the nil entries below ask SignWithSerial for
	// that draw. Producing its secret starts a counter for the next batch.
	serials := make([]*big.Int, len(certs))
	if ca.Serial != nil {
		serials = ca.ReserveSerials(len(certs))
	}
	for i, cert := range certs {
		if err := ca.SignWithSerial(cert, ttl, serials[i]); err != nil {
			return err
		}
	}
	return saveOver(s, ca)
}

func (c *CLI) cmdX509Issue(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}

	if len(args) < 1 || len(opt.X509.Issue.Name) == 0 {
		return r.Usage("x509 issue")
	}

	//Both the new certificates and the CA that signed them are written
	// back, and checking now means the refusal arrives before a key is
	// generated rather than after.
	if err := assertWritablePaths(append(append([]string(nil), args...), opt.X509.Issue.SignedBy)...); err != nil {
		return err
	}

	//Issuing writes each new certificate over whatever its path held.
	// Naming the signing authority as a destination — a slip of one word on
	// the command line — replaces the authority with a certificate it just
	// signed, taking its private key, its serial number, and its revocation
	// list with it, and everything it ever issued becomes unverifiable. And
	// naming the same destination twice would race one certificate's write
	// against the other's, which distinct paths are the whole point of a
	// batch avoiding.
	caPath, _, _ := vault.ParsePath(opt.X509.Issue.SignedBy)
	seen := map[string]bool{}
	for _, arg := range args {
		p, _, _ := vault.ParsePath(arg)
		if p == caPath {
			return fmt.Errorf("refusing to overwrite the signing authority %s with the certificate it signs", arg)
		}
		if seen[p] {
			return fmt.Errorf("refusing to issue two certificates to the same path %s", p)
		}
		seen[p] = true
	}

	//Every certificate in the batch carries the same SAN set from --name;
	// the subject is the one per-path attribute. A single path keeps the
	// old default of the first name; several default to each path's
	// basename, which is what tells the certificates apart. An explicit
	// --subject stamps the same subject on all of them, which defeats
	// that, so it draws a warning rather than a refusal.
	targets := make([]*issueTarget, len(args))
	for i, arg := range args {
		targets[i] = &issueTarget{arg: arg}
	}
	switch {
	case opt.X509.Issue.Subject == "" && len(args) == 1:
		targets[0].subject = fmt.Sprintf("CN=%s", opt.X509.Issue.Name[0])
	case opt.X509.Issue.Subject == "":
		basenames := make([]string, len(targets))
		counts := map[string]int{}
		for i, target := range targets {
			basenames[i] = pathBasename(target.arg)
			target.subject = fmt.Sprintf("CN=%s", basenames[i])
			counts[basenames[i]]++
		}
		//A shared basename is what tells otherwise-identical certificates
		// apart; two paths that collide on it get the same subject and the
		// same SAN set, which is silent unless something says so.
		warned := map[string]bool{}
		for _, name := range basenames {
			if counts[name] > 1 && !warned[name] {
				warned[name] = true
				_, _ = fmt.Fprintf(os.Stderr, "@Y{!!} %d paths share the basename %s; those certificates will carry identical subjects and SANs\n",
					counts[name], name)
			}
		}
	default:
		for _, target := range targets {
			target.subject = opt.X509.Issue.Subject
		}
		if len(args) > 1 {
			_, _ = fmt.Fprintf(os.Stderr, "@Y{!!} --subject %s applies to all %d certificates; without it each would default to its path's basename\n",
				opt.X509.Issue.Subject, len(args))
		}
	}

	refuse := func(target *issueTarget) {
		if !opt.Quiet {
			_, _ = fmt.Fprintf(os.Stderr, "@R{Cowardly refusing to create a new certificate in} @C{%s} @R{as it is already present in Vault}\n", target.arg)
		}
	}

	v := connect(true)
	if opt.SkipIfExists {
		//One read per destination decides every skip before a key is
		// generated: keygen-before-refusal burns seconds. The reads run
		// concurrently and the notices replay in argument order.
		readErrs := make([]error, len(targets))
		_ = parallel.EachLimit(context.Background(), targets, parallel.IOLimit(), func(_ context.Context, i int, target *issueTarget) error {
			_, err := v.Read(target.arg)
			readErrs[i] = err
			return nil
		})
		kept := targets[:0]
		for i, target := range targets {
			switch err := readErrs[i]; {
			case err == nil:
				refuse(target)
			case vault.IsNotFound(err):
				kept = append(kept, target)
			default:
				//A read that could not be made sense of is not the same
				// answer as a path with nothing on it, and only the latter
				// is permission to write.
				return err
			}
		}
		targets = kept
		//Every path already taken leaves nothing to issue, so the CA is
		// neither read nor written: no CRL bump, no burned serials.
		if len(targets) == 0 {
			return nil
		}
	}

	if len(opt.X509.Issue.KeyUsage) == 0 {
		opt.X509.Issue.KeyUsage = append(opt.X509.Issue.KeyUsage, "server_auth", "client_auth")
		if opt.X509.Issue.CA {
			opt.X509.Issue.KeyUsage = append(opt.X509.Issue.KeyUsage, "key_cert_sign", "crl_sign")
		}
	}

	//A malformed key spec, subject, key usage, signature algorithm, or
	// lifetime is knowable from the flags and paths alone, so all of them
	// are refused before the CA read and before any key generation is paid
	// for.
	spec, err := vault.ResolveKeySpec(opt.X509.Issue.Type, opt.X509.Issue.Bits, opt.X509.Issue.Curve, nil)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if _, err := vault.ParseSubject(target.subject); err != nil {
			return err
		}
	}

	usage, _, err := vault.HandleJointKeyUsages(opt.X509.Issue.KeyUsage)
	if err != nil {
		return err
	}
	if opt.X509.Issue.CA && usage != 0 && usage&x509.KeyUsageCRLSign == 0 {
		return fmt.Errorf("a certificate authority needs the crl_sign key usage to sign its revocation list; add --key-usage crl_sign")
	}
	if opt.X509.Issue.SigAlgorithm != "" {
		if _, err := vault.TranslateSignatureAlgorithm(opt.X509.Issue.SigAlgorithm); err != nil {
			return err
		}
	}

	if opt.X509.Issue.TTL == "" {
		opt.X509.Issue.TTL = "2y"
		if opt.X509.Issue.CA {
			opt.X509.Issue.TTL = "10y"
		}
	}
	ttl, err := duration(opt.X509.Issue.TTL)
	if err != nil {
		return err
	}

	// buildCerts assembles the batch's certificate templates around
	// already-drawn keys. Under a CA it runs once per read-modify-write
	// attempt: rebuilding from the flags gives every attempt fresh
	// template state -- in particular a SignatureAlgorithm that re-derives
	// from that attempt's CA key rather than carrying what a previous
	// attempt's signing filled in.
	buildCerts := func(keys []crypto.Signer) ([]*vault.X509, error) {
		certs := make([]*vault.X509, len(targets))
		for i, target := range targets {
			cert, err := vault.NewCertificateWithKey(target.subject,
				uniq(opt.X509.Issue.Name), opt.X509.Issue.KeyUsage,
				opt.X509.Issue.SigAlgorithm, keys[i])
			if err != nil {
				return nil, err
			}
			if opt.X509.Issue.CA {
				cert.MakeCA()
			}
			target.cert = cert
			certs[i] = cert
		}
		return certs, nil
	}

	if opt.X509.Issue.SignedBy == "" {
		//Self-signed: each certificate answers for itself, and no CA
		// read-modify-write exists to order around.
		keys, err := vault.GenerateKeysWhileFetching(spec, len(targets), parallel.CPULimit(), func() error { return nil })
		if err != nil {
			return err
		}
		if _, err := buildCerts(keys); err != nil {
			return err
		}
		for _, target := range targets {
			if err := target.cert.Sign(target.cert, ttl); err != nil {
				return err
			}
		}
	} else {
		//The CA read is a network round trip and the key draws are pure
		// CPU, and neither depends on the other, so the draws start now
		// and the read-modify-write below joins them only once the CA has
		// been read and verified -- a CA problem comes back without
		// waiting the draws out, exactly as before, with the abandoned
		// draws finishing into the buffered channel for the collector.
		type drawnKeys struct {
			keys []crypto.Signer
			err  error
		}
		keysCh := make(chan drawnKeys, 1)
		go func() {
			keys, err := vault.GenerateKeysWhileFetching(spec, len(targets), parallel.CPULimit(), func() error { return nil })
			keysCh <- drawnKeys{keys: keys, err: err}
		}()
		var (
			keys   []crypto.Signer
			joined bool
			warned bool
		)

		//The read-modify-write: the read that used to live in the keygen
		// overlap is now Update's own, so the version it observes is the
		// version the CA write names. Everything per-attempt parses from
		// that attempt's fresh read -- the X509 is never reused across
		// attempts, because producing its secret advances the CRL number
		// through the shared CRL pointer, and a reused object would
		// double-bump; conflicting means fresh CA state, fresh serials,
		// and freshly re-signed leaves, so no stale-serial certificate
		// can survive a retry. The keys alone carry over, drawn once.
		_, err := v.Update(opt.X509.Issue.SignedBy, func(s *vault.Secret, exists bool) (*vault.Secret, bool, error) {
			if !exists {
				p, _, _ := vault.ParsePath(opt.X509.Issue.SignedBy)
				return nil, false, vault.NewSecretNotFoundError(p)
			}
			ca, err := s.X509(true)
			if err != nil {
				return nil, false, err
			}
			//Signing with a certificate that is not an authority produces
			// one no relying party will accept, and nothing further along
			// says so: the certificate is written, looks ordinary, and
			// fails at the far end. Re-checked per attempt -- the path's
			// content may have changed under a conflict.
			if err := checkAuthority(ca, opt.X509.Issue.SignedBy); err != nil {
				return nil, false, err
			}
			if opt.X509.Issue.CA && !warned {
				warned = true
				warnIfPathTooShort(ca, opt.X509.Issue.SignedBy)
			}
			if !joined {
				drawn := <-keysCh
				if drawn.err != nil {
					return nil, false, drawn.err
				}
				keys, joined = drawn.keys, true
			}
			certs, err := buildCerts(keys)
			if err != nil {
				return nil, false, err
			}
			if err := signCertsUnderCA(s, ca, certs, ttl); err != nil {
				return nil, false, err
			}
			//The CA write -- Update's own -- lands before any certificate
			// write: a crash between the two burns reserved serials, which
			// is harmless, rather than leaving certificates the persisted
			// counter does not account for.
			return s, true, nil
		})
		if err != nil {
			return err
		}
	}

	//Generating the keys took time, and with --no-clobber a secret that was
	// created in it is as good a reason not to write as one that was there
	// at the start. Each write asks again, under check-and-set, and the
	// notices replay in argument order as they do above.
	writeErrs := make([]error, len(targets))
	taken := make([]bool, len(targets))
	_ = parallel.EachLimit(context.Background(), targets, parallel.IOLimit(), func(_ context.Context, i int, target *issueTarget) error {
		if opt.SkipIfExists {
			taken[i], writeErrs[i] = saveNew(v, target.arg, target.cert)
		} else {
			writeErrs[i] = target.cert.SaveTo(v, target.arg)
		}
		return nil
	})
	for i, target := range targets {
		if taken[i] {
			refuse(target)
		}
	}

	var failures []error
	for i, target := range targets {
		if writeErrs[i] != nil {
			failures = append(failures, fmt.Errorf("failed to write the certificate to %s: %s", target.arg, writeErrs[i]))
		}
	}
	if len(failures) == 0 {
		return nil
	}
	if len(targets) == 1 {
		//A lone destination fails the way it always has: the bare error.
		return writeErrs[0]
	}
	//The CA write already landed, so every serial that went out is
	// accounted for and the certificates that did write stand. Say which,
	// so a partial batch reads as partial rather than silently half-done.
	for i, target := range targets {
		if writeErrs[i] == nil && !taken[i] {
			_, _ = fmt.Fprintf(os.Stderr, "@G{wrote} @C{%s}\n", target.arg)
		}
	}
	return parallel.NewErrors(failures...)
}

// asStored returns cert as it is now, for telling afterwards whether what is
// kept in the Vault is still the certificate the changes to cert began with.
func asStored(cert *vault.X509) *vault.X509 {
	stored, certificate := *cert, *cert.Certificate
	stored.Certificate = &certificate
	return &stored
}

// resign signs cert under the authority at caPath and saves both. cert is the
// certificate at path with the changes asked for, and stored is the same one
// before any were made.
//
// Each save is a read-modify-write under check-and-set. The authority is
// parsed from what each attempt reads, never reused, since producing its
// secret advances the CRL number through the shared CRL pointer: a concurrent
// issuance or revocation forces another attempt, with a fresh serial number,
// rather than being overwritten.
//
// The certificate may be an authority as well, and then its serial counter
// and its revocation list may move while it is being signed. They are not
// part of what is being changed, so they are taken from what the save reads.
// The certificate and its key are, so finding other ones there means that
// somebody else has replaced them, and theirs stand.
//
// caPath and path can spell the same secret differently (a leading or
// trailing slash, or an escaped caret or colon). ParsePath resolves both the
// way the reads and writes do, which Canonicalize alone would not: it never
// unescapes. When they are one secret, the certificate is its own authority:
// it signs itself in the one save there is.
func resign(v *vault.Vault, path string, stored, cert *vault.X509, caPath string, ttl time.Duration) error {
	//Sign fills in an algorithm that is not set from the key it signs with.
	// Each attempt starts from what was asked for, rather than from what the
	// previous one settled on for a key that may have been replaced.
	algorithm := cert.Certificate.SignatureAlgorithm

	caSecret, _, _ := vault.ParsePath(caPath)
	certSecret, _, _ := vault.ParsePath(path)
	selfSigning := caSecret == certSecret
	var signer *x509.Certificate
	if !selfSigning {
		_, err := v.Update(caPath, func(s *vault.Secret, exists bool) (*vault.Secret, bool, error) {
			if !exists {
				return nil, false, vault.NewSecretNotFoundError(caSecret)
			}
			ca, err := s.X509(true)
			if err != nil {
				return nil, false, err
			}
			if err := checkAuthority(ca, caPath); err != nil {
				return nil, false, err
			}
			cert.Certificate.SignatureAlgorithm = algorithm
			cert.Intermediaries = chainUnder(ca, stored)
			if err := ca.Sign(cert, ttl); err != nil {
				return nil, false, err
			}
			if err := saveOver(s, ca); err != nil {
				return nil, false, err
			}
			signer = ca.Certificate
			return s, true, nil
		})
		if err != nil {
			return err
		}
	}

	_, err := v.Update(path, func(s *vault.Secret, exists bool) (*vault.Secret, bool, error) {
		if !exists {
			return nil, false, vault.NewSecretNotFoundError(certSecret)
		}
		current, err := s.X509(true)
		if err != nil {
			return nil, false, err
		}
		if !sameCertificate(current, stored) {
			return nil, false, fmt.Errorf("the certificate at %s was replaced by someone else in the meantime, and has been left as it is", path)
		}
		cert.Serial, cert.CRL = current.Serial, current.CRL
		if selfSigning {
			cert.Certificate.SignatureAlgorithm = algorithm
			//Signing itself, it has no issuer left to name, and the chain of one
			// it had before goes.
			cert.Intermediaries = nil
			if stored.IssuedBy(stored) {
				cert.Intermediaries = withoutOldCopies(stored.Intermediaries, stored.Certificate, cert.PrivateKey.Public())
			}
			if err := cert.Sign(cert, ttl); err != nil {
				return nil, false, err
			}
		}
		if err := saveOver(s, cert); err != nil {
			return nil, false, err
		}
		return s, true, nil
	})
	if err == nil {
		warnIfChainBroken(signer, cert.Intermediaries, path)
	}
	return err
}

// chainUnder returns the certificates to keep behind cert once ca, which is
// not cert itself, has signed it. One stored without any stays that way, and
// one that ca issued before keeps what it has, brought up to date. One that
// moves to ca leaves the chain of its old issuer and gets ca's own, without
// the root, which clients have to have already.
func chainUnder(ca, cert *vault.X509) []*x509.Certificate {
	if len(cert.Intermediaries) == 0 {
		return nil
	}
	if cert.IssuedBy(ca) {
		return refreshedChain(ca, cert.Intermediaries)
	}
	if selfSigned(ca) {
		return ca.Intermediaries
	}
	return append([]*x509.Certificate{ca.Certificate}, ca.Intermediaries...)
}

// refreshedChain returns chain with ca as it is now in the place of any older
// copy of it. A CA that has come under another issuer brings the certificates
// above it along, if it is stored with them, and one that has not has those
// brought up to date from there. Everything else in chain stays.
func refreshedChain(ca *vault.X509, chain []*x509.Certificate) []*x509.Certificate {
	at := slices.IndexFunc(chain, func(c *x509.Certificate) bool {
		return isOldCopy(c, ca.Certificate, ca.Certificate.PublicKey)
	})
	moved := !slices.ContainsFunc(chain, func(c *x509.Certificate) bool { return sameSubjectAndIssuer(c, ca.Certificate) })
	chain = withoutOldCopies(chain, ca.Certificate, ca.Certificate.PublicKey)
	if at < 0 {
		//Clients have the root already, and it was left out before.
		if selfSigned(ca) {
			return chain
		}
		at = 0
	}
	chain = slices.Insert(chain, at, ca.Certificate)

	below := ca.Certificate
	for _, link := range ca.Intermediaries {
		//What ca is stored with may be out of date as well, so it only counts
		// for as long as it accounts for the signatures.
		if cannotHaveSigned(link, below) {
			break
		}
		i := slices.IndexFunc(chain, func(c *x509.Certificate) bool { return sameSubjectAndIssuer(c, link) })
		switch {
		case i < 0 && moved && !bytes.Equal(link.RawSubject, link.RawIssuer):
			at++
			chain = slices.Insert(chain, at, link)
		case i >= 0 && (cannotHaveSigned(chain[i], below) || chain[i].NotAfter.Before(link.NotAfter)):
			chain[i] = link
		}
		below = link
		if i >= 0 {
			below = chain[i]
		}
	}
	return chain
}

// withoutOldCopies returns a copy of chain that leaves out what isOldCopy
// says are old copies of current.
func withoutOldCopies(chain []*x509.Certificate, current *x509.Certificate, key crypto.PublicKey) []*x509.Certificate {
	return slices.DeleteFunc(slices.Clone(chain), func(c *x509.Certificate) bool {
		return isOldCopy(c, current, key)
	})
}

// isOldCopy reports whether c is a copy of current, whose key is now key, that
// current stands in for. One that another CA has signed for the same key is
// not: it is another way to a root, and still a good one.
func isOldCopy(c, current *x509.Certificate, key crypto.PublicKey) bool {
	if !bytes.Equal(c.RawSubject, current.RawSubject) {
		return false
	}
	own, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	return sameSubjectAndIssuer(c, current) || !ok || !own.Equal(key)
}

// sameSubjectAndIssuer reports whether a and b have the same subject and issuer.
func sameSubjectAndIssuer(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawIssuer, b.RawIssuer)
}

// cannotHaveSigned reports whether the signature on cert is certainly not by
// issuer. One made with an algorithm Go does not check could be.
func cannotHaveSigned(issuer, cert *x509.Certificate) bool {
	err := cert.CheckSignatureFrom(issuer)
	var insecure x509.InsecureAlgorithmError
	return err != nil && !errors.Is(err, x509.ErrUnsupportedAlgorithm) && !errors.As(err, &insecure)
}

// warnIfChainBroken says so on standard error when chain, the bundle stored
// with the certificate at path, does not lead on from signer, the CA that
// signed it: a certificate in it has the name of the next issuer, and none of
// those that do has its key. That is what is left when a CA further up was
// reissued and the ones below it are not stored with it.
func warnIfChainBroken(signer *x509.Certificate, chain []*x509.Certificate, path string) {
	for range chain {
		if signer == nil || bytes.Equal(signer.RawSubject, signer.RawIssuer) {
			return
		}
		var next, wrong *x509.Certificate
		for _, link := range chain {
			if !bytes.Equal(link.RawSubject, signer.RawIssuer) {
				continue
			}
			if cannotHaveSigned(link, signer) {
				wrong = link
			} else if next == nil {
				next = link
			}
		}
		if next == nil && wrong != nil {
			_, _ = fmt.Fprintf(os.Stderr,
				"@Y{!!} the chain stored with @C{%s} will not verify: the copy of @C{%s} in it did not sign @C{%s}; replace it with the current one\n",
				path, wrong.Subject, signer.Subject)
		}
		signer = next
	}
}

// sameCertificate reports whether a and b are one certificate with one key.
func sameCertificate(a, b *vault.X509) bool {
	key, ok := a.PrivateKey.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b.PrivateKey.Public()) && bytes.Equal(a.Certificate.Raw, b.Certificate.Raw)
}

// replaceNames gives cert, the certificate at path, the names from --name in
// the place of the ones it has. Some of those may be of a kind that --name has
// no way to give, and losing them is worth a word on standard error.
func replaceNames(cert *vault.X509, names []string, path string) {
	if dropped := cert.SetNames(uniq(names)); len(dropped) > 0 {
		_, _ = fmt.Fprintf(os.Stderr,
			"@Y{!!} --name replaces every alternative name of @C{%s}, and drops the ones of kinds safe cannot set: %s\n",
			path, strings.Join(dropped, ", "))
	}
}

func (c *CLI) cmdX509Reissue(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}

	if len(args) != 1 {
		return r.Usage("x509 reissue")
	}
	if opt.SkipIfExists {
		_, _ = fmt.Fprintf(os.Stderr, "@R{!!} @C{--no-clobber} @R{is incompatible with} @C{safe x509 reissue}\n")
		return r.Usage("x509 reissue")
	}

	if err := assertWritablePaths(args[0], opt.X509.Reissue.SignedBy); err != nil {
		return err
	}

	v := connect(true)

	/* find the Certificate that we want to renew */
	s, err := v.Read(args[0])
	if err != nil {
		return err
	}
	cert, err := s.X509(true)
	if err != nil {
		return err
	}
	stored := asStored(cert)

	//Flag problems are knowable from the certificate just read and the
	// flags alone, so the spec and every override are validated here,
	// before the authority is found and before any key generation is paid
	// for. Most overrides are applied further down, after the fetch joins.
	// With no overriding flags the spec preserves the existing
	// certificate's key type and parameters; --type/--bits/--curve
	// override it.
	spec, err := vault.ResolveKeySpec(opt.X509.Reissue.Type, opt.X509.Reissue.Bits, opt.X509.Reissue.Curve, cert.PrivateKey)
	if err != nil {
		return err
	}
	if opt.X509.Reissue.Subject != "" {
		if _, err := vault.ParseSubject(opt.X509.Reissue.Subject); err != nil {
			return err
		}
	}
	//The key usages have no part in finding the authority, so they are
	// applied at once: a CA they leave unable to act as one is refused
	// before it gets a new key.
	if len(opt.X509.Reissue.KeyUsage) > 0 {
		cert.Certificate.KeyUsage, cert.Certificate.ExtKeyUsage, err = vault.HandleJointKeyUsages(opt.X509.Reissue.KeyUsage)
		if err != nil {
			return err
		}
	}
	if cert.IsCA() {
		if err := checkAuthority(cert, args[0]); err != nil {
			return err
		}
	}
	if opt.X509.Reissue.SigAlgorithm != "" {
		if _, err := vault.TranslateSignatureAlgorithm(opt.X509.Reissue.SigAlgorithm); err != nil {
			return err
		}
	}

	// Get new expiry date
	var ttl time.Duration
	if opt.X509.Reissue.TTL == "" {
		ttl = cert.Certificate.NotAfter.Sub(cert.Certificate.NotBefore)
	} else {
		ttl, err = duration(opt.X509.Reissue.TTL)
		if err != nil {
			return err
		}
	}

	//Which authority signed this is a fact about the certificate as stored,
	// and answering it reads the signature the certificate arrived with. The
	// changes below overwrite the algorithm that signature was made with, so
	// the authority has to be found before they are applied -- and finding
	// it is a network round trip the new key's generation does not depend
	// on, so the two run at the same time and join here.
	_, _ = fmt.Printf("\nGenerating new %s key...\n", spec.Describe())
	var (
		ca     *vault.X509
		caPath string
	)
	newKey, err := vault.GenerateKeyWhileFetching(spec, func() error {
		var ferr error
		ca, caPath, ferr = v.FindSigningCA(cert, args[0], opt.X509.Reissue.SignedBy)
		return ferr
	})
	if err != nil {
		return err
	}
	warnIfReparenting(cert, ca, caPath)
	if cert.IsCA() && ca != cert {
		warnIfPathTooShort(ca, caPath)
	}

	if len(opt.X509.Reissue.Name) > 0 {
		replaceNames(cert, opt.X509.Reissue.Name, args[0])
	}

	if opt.X509.Reissue.Subject != "" {
		cert.Certificate.Subject, err = vault.ParseSubject(opt.X509.Reissue.Subject)
		if err != nil {
			return err
		}

		cert.Certificate.RawSubject, err = asn1.Marshal(cert.Certificate.Subject.ToRDNSequence())
		if err != nil {
			return err
		}
	}

	if opt.X509.Reissue.SigAlgorithm != "" {
		sigAlgo, err := vault.TranslateSignatureAlgorithm(opt.X509.Reissue.SigAlgorithm)
		if err != nil {
			return err
		}

		cert.Certificate.SignatureAlgorithm = sigAlgo
	} else {
		// Re-derive the signature algorithm from the regenerated key and
		// signing CA at signing time, rather than preserving the previous
		// certificate's value, which may not match the new key.
		cert.Certificate.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	}

	cert.PrivateKey = newKey
	if err := resign(v, args[0], stored, cert, caPath, ttl); err != nil {
		return err
	}

	_, _ = fmt.Printf("Reissued x509 certificate at %s - expiry set to %s\n\n", args[0], cert.ExpiryString())

	return nil
}

func (c *CLI) cmdX509Renew(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}

	if len(args) != 1 {
		return r.Usage("x509 renew")
	}
	if opt.SkipIfExists {
		_, _ = fmt.Fprintf(os.Stderr, "@R{!!} @C{--no-clobber} @R{is incompatible with} @C{safe x509 renew}\n")
		return r.Usage("x509 renew")
	}

	if err := assertWritablePaths(args[0], opt.X509.Renew.SignedBy); err != nil {
		return err
	}

	v := connect(true)

	/* find the Certificate that we want to renew */
	s, err := v.Read(args[0])
	if err != nil {
		return err
	}
	cert, err := s.X509(true)
	if err != nil {
		return err
	}
	stored := asStored(cert)

	//Which authority signed this is a fact about the certificate as stored,
	// and answering it reads the signature the certificate arrived with.
	// --sig-algorithm overwrites the algorithm that signature was made with,
	// so the authority has to be found before the changes below are applied.
	ca, caPath, err := v.FindSigningCA(cert, args[0], opt.X509.Renew.SignedBy)
	if err != nil {
		return err
	}
	warnIfReparenting(cert, ca, caPath)
	if cert.IsCA() && ca != cert {
		warnIfPathTooShort(ca, caPath)
	}

	if len(opt.X509.Renew.Name) > 0 {
		replaceNames(cert, opt.X509.Renew.Name, args[0])
	}

	if opt.X509.Renew.Subject != "" {
		cert.Certificate.Subject, err = vault.ParseSubject(opt.X509.Renew.Subject)
		if err != nil {
			return err
		}

		cert.Certificate.RawSubject, err = asn1.Marshal(cert.Certificate.Subject.ToRDNSequence())
		if err != nil {
			return err
		}
	}

	if len(opt.X509.Renew.KeyUsage) > 0 {
		keyUsage, extKeyUsage, err := vault.HandleJointKeyUsages(opt.X509.Renew.KeyUsage)
		if err != nil {
			return err
		}

		cert.Certificate.KeyUsage = keyUsage
		cert.Certificate.ExtKeyUsage = extKeyUsage
	}
	//A CA that cannot be saved is refused before the authority above it
	// spends a serial number on it.
	if cert.IsCA() {
		if err := checkAuthority(cert, args[0]); err != nil {
			return err
		}
	}

	if opt.X509.Renew.SigAlgorithm != "" {
		sigAlgo, err := vault.TranslateSignatureAlgorithm(opt.X509.Renew.SigAlgorithm)
		if err != nil {
			return err
		}

		cert.Certificate.SignatureAlgorithm = sigAlgo
	} else {
		// Re-derive the signature algorithm from the signing CA's key at
		// signing time, rather than preserving the certificate's existing
		// value: SignWithSerial validates a set algorithm against the CA's
		// key instead of deriving one, so a CA reached via --signed-by (or
		// swapped concurrently mid-retry) with a different key type would
		// otherwise fail loudly instead of adapting -- matching reissue,
		// which regenerates the leaf key and faces the identical choice.
		cert.Certificate.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	}

	// Get new expiry date
	var ttl time.Duration
	if opt.X509.Renew.TTL == "" {
		ttl = cert.Certificate.NotAfter.Sub(cert.Certificate.NotBefore)
	} else {
		ttl, err = duration(opt.X509.Renew.TTL)
		if err != nil {
			return err
		}
	}

	if err := resign(v, args[0], stored, cert, caPath, ttl); err != nil {
		return err
	}

	_, _ = fmt.Printf("\nRenewed x509 certificate at %s - expiry set to %s\n\n", args[0], cert.ExpiryString())
	return nil
}

// keyReplacedSince reports whether ca is the authority that issued cert, now
// holding a different key. It is asked about a certificate whose signature
// ca's key does not account for, and only picks the words the refusal is put
// in: a name is all the two have in common, which is no reason to accept the
// certificate as one of ca's own. A certificate that names ca's current key
// and still fails the check is damaged rather than old.
func keyReplacedSince(cert, ca *vault.X509) bool {
	if !cert.IssuedBy(ca) {
		return false
	}
	signer, current := cert.Certificate.AuthorityKeyId, ca.Certificate.SubjectKeyId
	return len(signer) == 0 || len(current) == 0 || !bytes.Equal(signer, current)
}

func (c *CLI) cmdX509Revoke(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if opt.X509.Revoke.SignedBy == "" || len(args) != 1 {
		return r.Usage("x509 revoke")
	}

	//Only the CA is written; the certificate named on the command line is
	// read to find its serial number.
	if err := assertWritablePaths(opt.X509.Revoke.SignedBy); err != nil {
		return err
	}

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}
	v := connect(true)

	//The CA's read-modify-write runs under check-and-set: a concurrent
	// revocation or issuance landing between the read and the write
	// conflicts and forces a retry against the fresh CA, so the other
	// writer's revocation entries survive -- the exact lost-revocation
	// hazard this list exists to prevent. Both checks below run per
	// attempt, against each attempt's fresh CA, never a cached one.
	//
	// The certificate named on the command line is read once, lazily,
	// the first time an attempt gets past the checks below: its serial is
	// all the revocation needs, and it does not change with the CA's
	// state, so a later attempt reuses it rather than reading it again.
	// Reading it here rather than before Update keeps the CA's own
	// problems -- missing, or not actually a certificate authority --
	// ahead of a bad leaf argument: those are facts about --signed-by
	// that outlive this one invocation, where a leaf typo is a one-off
	// the next invocation fixes.
	var cert *vault.X509
	//Tracked across attempts to tell apart "already revoked before this
	// invocation started" (an ordinary repeat revoke -- still writes, see
	// below) from "revoked by someone else while we were retrying" (the
	// concurrent case, which does not). Keyed off what the FIRST attempt
	// saw, not off which attempt is running, so the decision stays stable
	// across every retry: a later attempt reusing an already-true flag
	// keeps declining, and one that starts false never flips to declining
	// just because a concurrent writer's own revocation is now visible.
	attempts := 0
	revokedBeforeUs := false
	_, err := v.Update(opt.X509.Revoke.SignedBy, func(cs *vault.Secret, exists bool) (*vault.Secret, bool, error) {
		if !exists {
			p, _, _ := vault.ParsePath(opt.X509.Revoke.SignedBy)
			return nil, false, vault.NewSecretNotFoundError(p)
		}
		ca, err := cs.X509(true)
		if err != nil {
			return nil, false, err
		}
		//Revocation is recorded on the CA's revocation list, and only a
		// certificate authority carries one.
		if err := checkAuthority(ca, opt.X509.Revoke.SignedBy); err != nil {
			return nil, false, err
		}

		if cert == nil {
			s, err := v.Read(args[0])
			if err != nil {
				return nil, false, err
			}
			cert, err = s.X509(false)
			if err != nil {
				return nil, false, err
			}
		}

		//A revocation list names serial numbers, and a serial number only
		// identifies a certificate within the authority that issued it.
		// safe numbers the certificates each of its CAs issues from one,
		// so a serial borrowed from another CA is very likely to be one
		// this CA handed out itself: revoking a foreign certificate would
		// revoke an unrelated one of the CA's own, and say nothing about
		// the certificate named here. Re-checked per attempt: a CA swapped
		// for a different authority mid-retry must be refused, not
		// credited with a foreign serial.
		if err := ca.Certificate.CheckSignature(
			cert.Certificate.SignatureAlgorithm,
			cert.Certificate.RawTBSCertificate,
			cert.Certificate.Signature,
		); err != nil {
			if keyReplacedSince(cert, ca) {
				return nil, false, fmt.Errorf("%s was issued before %s was reissued, and cannot be revoked under the new key",
					args[0], opt.X509.Revoke.SignedBy)
			}
			return nil, false, fmt.Errorf("%s was not signed by %s", args[0], opt.X509.Revoke.SignedBy)
		}

		//A concurrent writer may have revoked this same certificate
		// already; re-publishing the list to record nothing new would be
		// pointless churn, so the write is declined and the winner's
		// version stands. That guard must fire only for that concurrent
		// case, never for an ordinary repeat revoke of a certificate a
		// prior, unrelated run already revoked: the plan's "Rejected and
		// deferred" list explicitly declines to skip CRL republication
		// for an unchanged entry list (a byte-stable CRL walks past its
		// own NextUpdate), so a sequential re-revoke still writes, same
		// as it always did. attempts and revokedBeforeUs key the decision
		// off what the FIRST attempt saw, not off HasRevoked's answer on
		// whichever attempt happens to be running: a certificate already
		// on the list before this invocation started gets the write every
		// time; one that lands on the list only after a retry means
		// someone else recorded it for us, and only then is the write
		// declined.
		attempts++
		already := ca.HasRevoked(cert)
		if attempts == 1 {
			revokedBeforeUs = already
		}
		if already && !revokedBeforeUs {
			return nil, false, nil
		}

		/* revoke the Certificate */
		ca.Revoke(cert)
		if err := saveOver(cs, ca); err != nil {
			return nil, false, err
		}
		return cs, true, nil
	})
	return err
}

func (c *CLI) cmdX509Show(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if len(args) == 0 {
		return r.Usage("x509 show")
	}

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}
	v := connect(true)

	//A path that holds no certificate was reported on the screen and nowhere
	// else, so a run that showed nothing at all still exited 0 and a script
	// checking a batch of paths was told they were fine. A path that could
	// not be read ended the run where it stood, leaving the paths after it
	// unreported. Both are now said as they are reached, and the run answers
	// for them at the end.
	var unshown []string

	// The reads are prefetched; the report below stays sequential in
	// argument order, never fetch-completion order.
	fetches := prefetchReads(v, args)
	for i, path := range args {
		_, _ = fmt.Printf("%s:\n", path)

		var cert *vault.X509
		s, err := fetches[i].s, fetches[i].err
		if err == nil {
			cert, err = s.X509(false)
		}
		if err != nil {
			_, _ = fmt.Printf("  !! %s\n\n", err)
			unshown = append(unshown, path)
			continue
		}

		printX509(os.Stdout, cert)
	}

	if len(unshown) > 0 {
		return fmt.Errorf("no certificate to show at %s", strings.Join(unshown, ", "))
	}
	return nil
}

const day = 24 * time.Hour

// daysAway rounds a span of time still to come to the nearest whole day, so
// that a span of very nearly n days is reported as n rather than as the n-1
// whole days it technically holds.
func daysAway(d time.Duration) int {
	return int((d + day/2) / day)
}

// count names a quantity of something, in the singular when there is one of
// it.
func count(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// selfSigned reports whether a certificate is its own issuer. The names are
// compared as encoded, because Subject and Issuer leave out the attributes
// safe does not print, and a certificate may still share its name with the CA
// that signed it, which the key identifiers tell apart. A certificate that has
// not been through its encoding has only the printed names to compare.
func selfSigned(cert *vault.X509) bool {
	x := cert.Certificate
	if len(x.RawSubject) == 0 || len(x.RawIssuer) == 0 {
		return cert.Subject() == cert.Issuer()
	}
	if !bytes.Equal(x.RawSubject, x.RawIssuer) {
		return false
	}
	return len(x.SubjectKeyId) == 0 || len(x.AuthorityKeyId) == 0 ||
		bytes.Equal(x.SubjectKeyId, x.AuthorityKeyId)
}

// printX509 renders the human-readable detail block for a single
// certificate to w. Output is identical to the original inline
// rendering in cmdX509Show (go-ansi Printf is Fprintf to os.Stdout).
func printX509(w io.Writer, cert *vault.X509) {
	_, _ = fmt.Fprintf(w, "  @G{%s}\n\n", cert.Subject())
	if !selfSigned(cert) {
		_, _ = fmt.Fprintf(w, "  issued by: @C{%s}\n", cert.Issuer())
		for i := range cert.Intermediaries {
			_, _ = fmt.Fprintf(w, "        via: @C{%s}\n", cert.IntermediarySubject(i))
		}
	} else {
		_, _ = fmt.Fprintf(w, "  @C{self-signed}\n")
	}

	toStart := time.Until(cert.Certificate.NotBefore)
	toEnd := time.Until(cert.Certificate.NotAfter)

	//A wait or a countdown is reported to the nearest day rather than in
	// whole days elapsed. A certificate issued to run for 30 days is a moment
	// short of 30 days old the instant it is written, and counting whole days
	// reported every one of them one day short.
	switch days := daysAway(toStart); {
	case toStart <= 0:
		//Already in force; nothing to say about it starting.
	case days <= 1:
		//Rounding a wait of a few hours to no days at all said nothing at
		// all, and a certificate that cannot be used yet read as usable.
		if toStart < day {
			_, _ = fmt.Fprintf(w, "  @Y{not valid yet}\n")
		} else {
			_, _ = fmt.Fprintf(w, "  @Y{not valid for another day}\n")
		}
	default:
		_, _ = fmt.Fprintf(w, "  @Y{not valid for another %d days}\n", days)
	}

	//Time already spent is counted in whole days, which is how "expired two
	// days ago" is read; time still to come is rounded, as above.
	switch days := daysAway(toEnd); {
	case toEnd <= -2*day:
		_, _ = fmt.Fprintf(w, "  @R{EXPIRED %d days ago}\n", int(-toEnd/day))
	case toEnd <= -day:
		_, _ = fmt.Fprintf(w, "  @R{EXPIRED a day ago}\n")
	case toEnd <= 0:
		_, _ = fmt.Fprintf(w, "  @R{EXPIRED}\n")
	case toEnd < day:
		//The case whole days cannot tell from an expired certificate: still
		// valid, and out of days. It used to be reported as EXPIRED.
		_, _ = fmt.Fprintf(w, "  @Y{expires in less than a day}\n")
	case days <= 1:
		_, _ = fmt.Fprintf(w, "  @Y{expires in a day}\n")
	case days < 30:
		_, _ = fmt.Fprintf(w, "  @Y{expires in %d days}\n", days)
	default:
		_, _ = fmt.Fprintf(w, "  expires in @G{%d days}\n", days)
	}
	_, _ = fmt.Fprintf(w, "  valid from @C{%s} - @C{%s}", cert.Certificate.NotBefore.Format("Jan 2 2006"), cert.Certificate.NotAfter.Format("Jan 2 2006"))

	//The life a certificate was issued for is given in the largest unit that
	// counts it. Years and days used to be the only two, divided at 360 days
	// -- five short of the year the years are counted in -- so a life of 360
	// to 364 days divided to nothing and was reported as `~0 years'. A life
	// of a few hours, which `--ttl 12h' asks for, had the same nothing to say
	// for itself in days.
	life := cert.Certificate.NotAfter.Sub(cert.Certificate.NotBefore)
	switch {
	case life < day:
		_, _ = fmt.Fprintf(w, " (@M{~%s})\n", count(int(life/time.Hour), "hour"))
	case life < 365*day:
		_, _ = fmt.Fprintf(w, " (@M{~%s})\n", count(int(life/day), "day"))
	default:
		_, _ = fmt.Fprintf(w, " (@M{~%s})\n", count(int(life/(365*day)), "year"))
	}
	_, _ = fmt.Fprintf(w, "\n")

	n := 0
	_, _ = fmt.Fprintf(w, "  for the following purposes:\n")
	if cert.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{digital-signature}  can be used to verify digital signatures.\n")
	}
	if cert.KeyUsage&x509.KeyUsageContentCommitment != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{non-repudiation}    can be used for non-repudiation / content commitment.\n")
	}
	if cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{key-encipherment}   can be used encrypt other keys, for transport.\n")
	}
	if cert.KeyUsage&x509.KeyUsageDataEncipherment != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{data-encipherment}  can be used to encrypt user data directly.\n")
	}
	if cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{key-agreement}      can be used in key exchange, a la Diffie-Hellman key exchange.\n")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{key-cert-sign}      can be used to verify digital signatures on public key certificates.\n")
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign != 0 {
		n++
		_, _ = fmt.Fprintf(w, "    - @C{crl-sign}           can be used to verify digital signatures on certificate revocation lists.\n")
	}
	if cert.KeyUsage&x509.KeyUsageEncipherOnly != 0 {
		n++
		if cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
			_, _ = fmt.Fprintf(w, "    - @C{encipher-only}      can only be used to encrypt data in a key exchange.\n")
		} else {
			_, _ = fmt.Fprintf(w, "    - @C{encipher-only}      this key-usage is undefined if key-agreement is not set (which it isn't).\n")
		}
	}
	if cert.KeyUsage&x509.KeyUsageDecipherOnly != 0 {
		n++
		if cert.KeyUsage&x509.KeyUsageKeyAgreement != 0 {
			_, _ = fmt.Fprintf(w, "    - @C{decipher-only}      can only be used to decrypt data in a key exchange.\n")
		} else {
			_, _ = fmt.Fprintf(w, "    - @C{decipher-only}      this key-usage is undefined if key-agreement is not set (which it isn't).\n")
		}
	}
	for _, ku := range cert.ExtKeyUsage {
		n++
		switch ku {
		default:
			n--
		case x509.ExtKeyUsageClientAuth:
			_, _ = fmt.Fprintf(w, "    - @C{client-auth}*       can be used by a TLS client for authentication.\n")
		case x509.ExtKeyUsageServerAuth:
			_, _ = fmt.Fprintf(w, "    - @C{server-auth}*       can be used by a TLS server for authentication.\n")
		case x509.ExtKeyUsageCodeSigning:
			_, _ = fmt.Fprintf(w, "    - @C{code-signing}*      can be used to sign software packages to prove source.\n")
		case x509.ExtKeyUsageEmailProtection:
			_, _ = fmt.Fprintf(w, "    - @C{email-protection}*  can be used to protect email (signing, encryption, and key exchange).\n")
		case x509.ExtKeyUsageTimeStamping:
			_, _ = fmt.Fprintf(w, "    - @C{timestamping}*      can be used to generate trusted timestamps.\n")
		}
	}
	if n == 0 {
		_, _ = fmt.Fprintf(w, "    (no special key usage constraints present)\n")
	}
	_, _ = fmt.Fprintf(w, "\n")

	_, _ = fmt.Fprintf(w, "  key: @G{%s}\n\n", cert.KeyDescription())

	_, _ = fmt.Fprintf(w, "  signed with the algorithm ")
	sigView := map[x509.SignatureAlgorithm]string{
		x509.UnknownSignatureAlgorithm: "Unknown",
		x509.MD2WithRSA:                "MD2 With RSA",
		x509.MD5WithRSA:                "MD5 With RSA",
		x509.SHA1WithRSA:               "SHA1 With RSA",
		x509.SHA256WithRSA:             "SHA256 With RSA",
		x509.SHA384WithRSA:             "SHA384 With RSA",
		x509.SHA512WithRSA:             "SHA512 With RSA",
		x509.DSAWithSHA1:               "DSA With SHA1",
		x509.DSAWithSHA256:             "DSA With SHA256",
		x509.ECDSAWithSHA1:             "ECDSA With SHA1",
		x509.ECDSAWithSHA256:           "ECDSA With SHA256",
		x509.ECDSAWithSHA384:           "ECDSA With SHA384",
		x509.ECDSAWithSHA512:           "ECDSA With SHA512",
		x509.SHA256WithRSAPSS:          "SHA256 With RSAPSS",
		x509.SHA384WithRSAPSS:          "SHA384 With RSAPSS",
		x509.SHA512WithRSAPSS:          "SHA512 With RSAPSS",
	}
	//An algorithm the table above does not name is named the way Go names it,
	// which for Ed25519 -- what `safe x509 issue --type ed25519' signs with --
	// is `Ed25519'. Reading the table alone, the line came out with nothing
	// after it.
	sigAlgo, ok := sigView[cert.Certificate.SignatureAlgorithm]
	if !ok {
		sigAlgo = cert.Certificate.SignatureAlgorithm.String()
	}
	_, _ = fmt.Fprintf(w, "@G{%s}\n", sigAlgo)
	_, _ = fmt.Fprintf(w, "\n")

	_, _ = fmt.Fprintf(w, "  for the following names:\n")
	for _, s := range cert.Certificate.DNSNames {
		_, _ = fmt.Fprintf(w, "    - @G{%s} (DNS)\n", s)
	}
	for _, s := range cert.Certificate.EmailAddresses {
		_, _ = fmt.Fprintf(w, "    - @G{%s} (email)\n", s)
	}
	for _, s := range cert.Certificate.IPAddresses {
		_, _ = fmt.Fprintf(w, "    - @G{%s} (IP)\n", s)
	}
	_, _ = fmt.Fprintf(w, "\n")

	serialString := fmt.Sprintf("@M{%[1]d} (@M{%#[1]x})", cert.Certificate.SerialNumber)
	if cert.Certificate.SerialNumber.Cmp(big.NewInt(1000)) == 1 {
		serialString = fmt.Sprintf("@M{%s}", cert.FormatSerial())
	}
	_, _ = fmt.Fprintf(w, "  serial: %s\n", serialString)
	_, _ = fmt.Fprintf(w, "  ")
	if cert.IsCA() {
		_, _ = fmt.Fprintf(w, "@G{is}")
	} else {
		_, _ = fmt.Fprintf(w, "@Y{is not}")
	}
	_, _ = fmt.Fprintf(w, " a CA\n")
	_, _ = fmt.Fprintf(w, "\n")
}

func (c *CLI) cmdX509Crl(command string, args ...string) error {
	opt := c.opt
	r := c.r

	if !opt.X509.CRL.Renew || len(args) != 1 {
		return r.Usage("x509 crl")
	}

	//Regenerating the CRL saves the CA back over itself.
	if err := assertWritablePaths(args[0]); err != nil {
		return err
	}

	if _, err := rc.Apply(opt.UseTarget); err != nil {
		return err
	}
	v := connect(true)

	//A read-modify-write under check-and-set, like every other CA save: a
	// revocation some concurrent process records between this read and
	// this write must survive into the regenerated list, so a conflict
	// re-parses the fresh CA -- never a reused object, whose CRL number
	// would double-bump -- and re-signs from that.
	_, err := v.Update(args[0], func(s *vault.Secret, exists bool) (*vault.Secret, bool, error) {
		if !exists {
			p, _, _ := vault.ParsePath(args[0])
			return nil, false, vault.NewSecretNotFoundError(p)
		}
		ca, err := s.X509(true)
		if err != nil {
			return nil, false, err
		}

		if err := checkAuthority(ca, args[0]); err != nil {
			return nil, false, err
		}

		/* simply re-saving the CA X509 object regens the CRL */
		if err := saveOver(s, ca); err != nil {
			return nil, false, err
		}
		return s, true, nil
	})
	return err
}
