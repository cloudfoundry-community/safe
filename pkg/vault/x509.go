package vault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 - SHA1 used for certificate fingerprint calculation per RFC standard
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/cloudfoundry-community/safe/internal/parallel"
)

type X509 struct {
	Intermediaries []*x509.Certificate
	Certificate    *x509.Certificate
	PrivateKey     crypto.Signer
	Serial         *big.Int
	CRL            *x509.RevocationList

	KeyUsage    x509.KeyUsage
	ExtKeyUsage []x509.ExtKeyUsage

	//Whether the certificate, as it was read, had signed itself. Its subject
	// may be given another name after that, and no longer show it.
	wasSelfSigned bool
}

// KeySpec describes the key algorithm and parameters to generate for a
// certificate. Exactly one of Bits (RSA) or Curve (ECDSA) is meaningful,
// depending on Algorithm. Ed25519 takes no parameters.
type KeySpec struct {
	Algorithm string         // "rsa", "ec", or "ed25519"
	Bits      int            // RSA modulus size (rsa only)
	Curve     elliptic.Curve // ECDSA curve (ec only)
}

// Describe returns a human-readable summary of the key spec, e.g.
// "4096-bit RSA", "ECDSA P-256", or "Ed25519".
func (k KeySpec) Describe() string {
	switch k.Algorithm {
	case "rsa":
		return fmt.Sprintf("%d-bit RSA", k.Bits)
	case "ec":
		return fmt.Sprintf("ECDSA %s", curveDisplayName(k.Curve))
	case "ed25519":
		return "Ed25519"
	}
	return "unknown key"
}

// curveDisplayName maps an elliptic curve to its canonical display name.
func curveDisplayName(c elliptic.Curve) string {
	switch c {
	case elliptic.P256():
		return "P-256"
	case elliptic.P384():
		return "P-384"
	case elliptic.P521():
		return "P-521"
	}
	if c != nil {
		return c.Params().Name
	}
	return "unknown-curve"
}

// parseCurve resolves a user-supplied curve name to an elliptic.Curve.
// Accepts p256/p-256/256 forms, case-insensitively.
func parseCurve(name string) (elliptic.Curve, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "-", "")
	n = strings.TrimPrefix(n, "p")
	switch n {
	case "256":
		return elliptic.P256(), nil
	case "384":
		return elliptic.P384(), nil
	case "521":
		return elliptic.P521(), nil
	}
	return nil, fmt.Errorf("ECDSA curve must be p256, p384, or p521; got %q", name)
}

// ResolveKeySpec builds a KeySpec from CLI inputs. keyType is one of
// "rsa", "ec"/"ecdsa", or "ed25519" (empty defers to the existing key's
// type, or RSA when there is no existing key). bits and curve apply to RSA
// and ECDSA respectively; when omitted they fall back to the existing key's
// parameters (for reissue) or to defaults (rsa:4096, ec:p256).
func ResolveKeySpec(keyType string, bits int, curve string, existing crypto.Signer) (KeySpec, error) {
	algo := strings.ToLower(strings.TrimSpace(keyType))
	if algo == "ecdsa" {
		algo = "ec"
	}

	if algo == "" {
		switch existing.(type) {
		case *ecdsa.PrivateKey:
			algo = "ec"
		case ed25519.PrivateKey:
			algo = "ed25519"
		default:
			algo = "rsa"
		}
	}

	// Reject parameter flags that do not belong to the resolved algorithm, so a
	// destructive reissue cannot silently ignore a requested key strength or
	// curve (e.g. --bits on an EC certificate, or --curve on an RSA one).
	if bits != 0 && algo != "rsa" {
		return KeySpec{}, fmt.Errorf("--bits applies only to RSA keys, not %s keys", algo)
	}
	if curve != "" && algo != "ec" {
		return KeySpec{}, fmt.Errorf("--curve applies only to EC keys, not %s keys", algo)
	}

	switch algo {
	case "rsa":
		inherited := false
		if bits == 0 {
			if k, ok := existing.(*rsa.PrivateKey); ok {
				bits, inherited = k.N.BitLen(), true
			} else {
				bits = 4096
			}
		}
		//The list is what may be asked for. An imported key can have a size
		// that is not on it, and keeping that size is no request at all.
		if bits != 1024 && bits != 2048 && bits != 4096 && !(inherited && bits >= 2048) {
			return KeySpec{}, fmt.Errorf("RSA key strength must be one of 1024, 2048, or 4096; got %d", bits)
		}
		return KeySpec{Algorithm: "rsa", Bits: bits}, nil

	case "ec":
		var c elliptic.Curve
		if curve != "" {
			var err error
			if c, err = parseCurve(curve); err != nil {
				return KeySpec{}, err
			}
		} else if k, ok := existing.(*ecdsa.PrivateKey); ok {
			c = k.Curve
		} else {
			c = elliptic.P256()
		}
		return KeySpec{Algorithm: "ec", Curve: c}, nil

	case "ed25519":
		return KeySpec{Algorithm: "ed25519"}, nil
	}

	return KeySpec{}, fmt.Errorf("unrecognized key type %q; use rsa, ec, or ed25519", keyType)
}

// generateKeyFn is generateKey behind a package-level variable, so tests can
// park key generation on a barrier and prove it overlaps the CA fetch in
// GenerateKeyWhileFetching without paying for real RSA arithmetic -- see the
// SetGenerateKeyForTest hook in export_test.go, which mirrors the
// dhparamGen seam in dhparam.go.
var generateKeyFn = generateKey

// GenerateKey produces a new private key (as a crypto.Signer) per the spec.
func GenerateKey(spec KeySpec) (crypto.Signer, error) {
	return generateKeyFn(spec)
}

func generateKey(spec KeySpec) (crypto.Signer, error) {
	switch spec.Algorithm {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, spec.Bits)
	case "ec":
		return ecdsa.GenerateKey(spec.Curve, rand.Reader)
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	}
	return nil, fmt.Errorf("unrecognized key algorithm %q", spec.Algorithm)
}

// GenerateKeyWhileFetching generates a private key per spec while fetch --
// typically the read and parse of the signing CA -- runs on the calling
// goroutine, and hands the key over once both are done. It is the n=1
// shape of GenerateKeysWhileFetching and keeps its contract: a fetch
// failure returns immediately without waiting the generation out.
func GenerateKeyWhileFetching(spec KeySpec, fetch func() error) (crypto.Signer, error) {
	keys, err := GenerateKeysWhileFetching(spec, 1, 1, fetch)
	if err != nil {
		return nil, err
	}
	return keys[0], nil
}

// GenerateKeysWhileFetching generates n private keys per spec, at most
// limit at a time, while fetch -- typically the read and parse of the
// signing CA -- runs on the calling goroutine, and hands the keys over
// once both are done. Every key is its own full-quality draw from
// crypto/rand; none is shared or discarded. A fetch failure returns
// immediately without waiting the draws out; the abandoned draws run to
// completion and deliver into a buffered channel nobody reads, so the
// keys are collected by the garbage collector rather than a parked
// goroutine leaking.
func GenerateKeysWhileFetching(spec KeySpec, n, limit int, fetch func() error) ([]crypto.Signer, error) {
	type generated struct {
		keys []crypto.Signer
		err  error
	}
	done := make(chan generated, 1)
	go func() {
		keys := make([]crypto.Signer, n)
		err := parallel.EachLimit(context.Background(), keys, limit, func(_ context.Context, i int, _ crypto.Signer) error {
			key, kerr := generateKeyFn(spec)
			if kerr != nil {
				return kerr
			}
			keys[i] = key
			return nil
		})
		done <- generated{keys, err}
	}()

	if err := fetch(); err != nil {
		return nil, err
	}

	gen := <-done
	if gen.err != nil {
		return nil, fmt.Errorf("key generation failed: %w", gen.err)
	}
	return gen.keys, nil
}

// algoForKey returns the x509 public key algorithm and a sane default
// signature algorithm for the given signer.
func algoForKey(key crypto.Signer) (x509.PublicKeyAlgorithm, x509.SignatureAlgorithm, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return x509.RSA, x509.SHA512WithRSA, nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return x509.ECDSA, x509.ECDSAWithSHA256, nil
		case elliptic.P384():
			return x509.ECDSA, x509.ECDSAWithSHA384, nil
		case elliptic.P521():
			return x509.ECDSA, x509.ECDSAWithSHA512, nil
		default:
			return x509.ECDSA, x509.ECDSAWithSHA256, nil
		}
	case ed25519.PrivateKey:
		return x509.Ed25519, x509.PureEd25519, nil
	}
	return x509.UnknownPublicKeyAlgorithm, x509.UnknownSignatureAlgorithm,
		fmt.Errorf("unsupported key type %T", key)
}

// validateSigAlgoForKey ensures a user-requested signature algorithm is
// compatible with the key's algorithm family.
func validateSigAlgoForKey(key crypto.Signer, algo x509.SignatureAlgorithm) error {
	switch key.(type) {
	case *rsa.PrivateKey:
		switch algo {
		case x509.MD5WithRSA, x509.SHA1WithRSA, x509.SHA256WithRSA,
			x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
			return nil
		}
		return fmt.Errorf("signature algorithm %v is not compatible with an RSA key", algo)
	case *ecdsa.PrivateKey:
		switch algo {
		case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
			return nil
		}
		return fmt.Errorf("signature algorithm %v is not compatible with an ECDSA key", algo)
	case ed25519.PrivateKey:
		if algo != x509.PureEd25519 {
			return fmt.Errorf("Ed25519 keys only support the ed25519 signature algorithm, not %v", algo)
		}
		return nil
	}
	return nil
}

// marshalPrivateKeyPEM serializes a private key to PEM. RSA keys use PKCS#1
// ("RSA PRIVATE KEY") to preserve byte-identical output with prior versions;
// all other key types use PKCS#8 ("PRIVATE KEY").
func marshalPrivateKeyPEM(signer crypto.Signer) (string, error) {
	if k, ok := signer.(*rsa.PrivateKey); ok {
		return string(pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k),
		})), nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return "", fmt.Errorf("failed to marshal private key as PKCS#8: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})), nil
}

// KeyDescription summarizes the certificate's public key algorithm and
// parameters for display, e.g. "RSA (4096 bit)", "ECDSA (P-256)", "Ed25519".
func (x X509) KeyDescription() string {
	switch pub := x.Certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA (%d bit)", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA (%s)", curveDisplayName(pub.Curve))
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "unknown"
}

// nextKeyBlock decodes the first PEM block in data that could be a private
// key, and returns what follows it. openssl writes the curve of an EC key as
// an EC PARAMETERS block of its own beside the key; the key names its curve
// too, so that block is passed over. The block is nil when nothing is left
// to decode, which is how trailing whitespace reads.
func nextKeyBlock(data []byte) (block *pem.Block, rest []byte) {
	rest = data
	for {
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "EC PARAMETERS" {
			return block, rest
		}
	}
}

func (s Secret) X509(requireKey bool) (*X509, error) {
	if !s.Has("certificate") {
		return nil, fmt.Errorf("not a valid certificate (missing the `certificate` attribute)")
	}
	if !s.Has("key") && requireKey {
		return nil, fmt.Errorf("not a valid certificate (missing the `key` attribute)")
	}

	b := []byte(s.Get("certificate"))
	block, rest := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("not a valid certificate (failed to decode certificate PEM block)")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("not a valid certificate (type '%s' != 'CERTIFICATE')", block.Type)
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a valid certificate (%w)", err)
	}

	var (
		n              int
		intermediaries []*x509.Certificate
	)

	for len(rest) > 0 {
		n++
		b = rest
		block, rest = pem.Decode(b)
		if block == nil {
			//There might be trailing whitespace or certificate annotations, so we
			//don't want to return an error here. Not erroring here could
			//accidentally let a typo slip through (like a missing dash in the PEM
			//header), but if that becomes an issue, we can do some heuristics to
			//warn on that.
			break
		}

		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("intermediary #%d: not a valid certificate (type '%s' != 'CERTIFICATE')", n, block.Type)
		}

		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("intermediary #%d: not a valid certificate (%w)", n, err)
		}

		intermediaries = append(intermediaries, c)
	}

	var key crypto.Signer
	if requireKey {
		v := s.Get("key")
		block, rest = nextKeyBlock([]byte(v))
		if block == nil {
			return nil, fmt.Errorf("not a valid certificate (failed to decode key PEM block)")
		}
		if another, _ := nextKeyBlock(rest); another != nil {
			return nil, fmt.Errorf("contains multiple keys (what?)")
		}

		switch block.Type {
		case "RSA PRIVATE KEY":
			k, parseErr := x509.ParsePKCS1PrivateKey(block.Bytes)
			if parseErr != nil {
				return nil, fmt.Errorf("not a valid RSA private key (%w)", parseErr)
			}
			key = k

		case "PRIVATE KEY":
			raw, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
			if parseErr != nil {
				return nil, fmt.Errorf("not a valid private key (%w)", parseErr)
			}
			signer, ok := raw.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("private key type %T does not support signing", raw)
			}
			key = signer

		case "EC PRIVATE KEY":
			k, parseErr := x509.ParseECPrivateKey(block.Bytes)
			if parseErr != nil {
				return nil, fmt.Errorf("not a valid EC private key (%w)", parseErr)
			}
			key = k

		default:
			return nil, fmt.Errorf("not a valid certificate (unrecognized key PEM type '%s')", block.Type)
		}
	}

	o := &X509{
		Intermediaries: intermediaries,
		Certificate:    cert,
		PrivateKey:     key,
		KeyUsage:       cert.KeyUsage,
		ExtKeyUsage:    cert.ExtKeyUsage,

		wasSelfSigned: bytes.Equal(cert.RawSubject, cert.RawIssuer) &&
			(len(cert.AuthorityKeyId) == 0 || bytes.Equal(cert.SubjectKeyId, cert.AuthorityKeyId)),
	}

	if s.Has("serial") {
		v := s.Get("serial")
		//The counter runs up to 2^159, so the stored hex has to come back
		// through a big integer: a 64-bit parse refuses any counter that
		// has passed 2^63, and the CA stops parsing mid-life.
		serial, ok := new(big.Int).SetString(v, 16)
		if !ok {
			return nil, fmt.Errorf("not a valid CA certificate (serial '%s' is malformed)", v)
		}
		o.Serial = serial
	}

	if s.Has("crl") {
		v := s.Get("crl")
		block, _ := pem.Decode([]byte(v))
		var crlDER []byte
		if block != nil {
			crlDER = block.Bytes
		} else {
			crlDER = []byte(v)
		}
		crl, err := x509.ParseRevocationList(crlDER)
		if err != nil {
			return nil, fmt.Errorf("not a valid CA certificate (CRL parsing failed: %w)", err)
		}
		o.CRL = crl
	}

	return o, nil
}

func formatSubject(name pkix.Name) string {
	ss := []string{}
	if name.CommonName != "" {
		ss = append(ss, fmt.Sprintf("cn=%s", name.CommonName))
	}
	for _, s := range name.Country {
		ss = append(ss, fmt.Sprintf("c=%s", s))
	}
	for _, s := range name.Province {
		ss = append(ss, fmt.Sprintf("st=%s", s))
	}
	for _, s := range name.Locality {
		ss = append(ss, fmt.Sprintf("l=%s", s))
	}
	for _, s := range name.Organization {
		ss = append(ss, fmt.Sprintf("o=%s", s))
	}
	for _, s := range name.OrganizationalUnit {
		ss = append(ss, fmt.Sprintf("ou=%s", s))
	}

	return strings.Join(ss, ",")
}

func (x *X509) Subject() string {
	return formatSubject(x.Certificate.Subject)
}

func (x *X509) Issuer() string {
	return formatSubject(x.Certificate.Issuer)
}

func (x *X509) IntermediarySubject(n int) string {
	return formatSubject(x.Intermediaries[n].Subject)
}

// IssuedBy reports whether ca is the authority the certificate came in
// under, by comparing the authority's Subject to the certificate's Issuer.
//
// A cryptographic signature check would answer "no" for an authority that
// has since rotated to a fresh key -- the ordinary `safe x509 reissue` of a
// CA -- even though it is still the same authority, and every leaf beneath
// it would become unrenewable. Subject and Issuer stay equal across a
// rotation, and differ for an authority that never issued the certificate
// at all.
func (x *X509) IssuedBy(ca *X509) bool {
	if x == nil || ca == nil || x.Certificate == nil || ca.Certificate == nil {
		return false
	}
	return bytes.Equal(ca.Certificate.RawSubject, x.Certificate.RawIssuer)
}

var subjectSeparator = regexp.MustCompile(" *= *")

func ParseSubject(subj string) (pkix.Name, error) {
	/* parse subject names that look like this:
	    /cn=foo.bl/c=us/st=ny/l=buffalo/o=stark & wayne/ou=r&d
	and  CN=foo.bl,C=us,ST=ny,L=buffalo,O=stark & wayne,OU=r&d
	*/

	var (
		pairs []string
		name  pkix.Name
	)

	if len(subj) == 0 {
		return name, fmt.Errorf("subject string cannot be empty")
	}

	if subj[0] == '/' {
		pairs = strings.Split(subj[1:], "/")
	} else {
		pairs = strings.Split(subj, ",")
	}

	for _, pair := range pairs {
		kv := subjectSeparator.Split(pair, 2)
		if len(kv) != 2 {
			return name, fmt.Errorf("malformed subject component '%s'", pair)
		}
		switch kv[0] {
		case "CN", "cn":
			if name.CommonName != "" {
				return name, fmt.Errorf("multiple common names (CN) found in '%s'", subj)
			}
			name.CommonName = kv[1]
		case "C", "c":
			name.Country = append(name.Country, kv[1])
		case "ST", "st":
			name.Province = append(name.Province, kv[1])
		case "L", "l":
			name.Locality = append(name.Locality, kv[1])
		case "O", "o":
			name.Organization = append(name.Organization, kv[1])
		case "OU", "ou":
			name.OrganizationalUnit = append(name.OrganizationalUnit, kv[1])
		default:
			return name, fmt.Errorf("unrecognized subject component '%s=%s'", kv[0], kv[1])
		}
	}

	return name, nil
}

func CategorizeSANs(in []string) (ips []net.IP, domains, emails []string) {
	ips = make([]net.IP, 0)
	domains = make([]string, 0)
	emails = make([]string, 0)

	for _, s := range in {
		ip := net.ParseIP(s)
		if ip != nil {
			ips = append(ips, ip)
			continue
		}

		// Note: strings.Index(s, "@") > 0 (not strings.Contains) is intentional —
		// an "@" at position 0 (e.g. "@foo") has an empty local-part and is
		// treated as a domain, not an email. See TestCategorizeSANs.
		if strings.Index(s, "@") > 0 {
			emails = append(emails, s)
		} else {
			domains = append(domains, s)
		}
	}

	return
}

var keyUsageLookup = map[string]x509.KeyUsage{
	"digital_signature":  x509.KeyUsageDigitalSignature,
	"non_repudiation":    x509.KeyUsageContentCommitment,
	"content_commitment": x509.KeyUsageContentCommitment,
	"key_encipherment":   x509.KeyUsageKeyEncipherment,
	"data_encipherment":  x509.KeyUsageDataEncipherment,
	"key_agreement":      x509.KeyUsageKeyAgreement,
	"key_cert_sign":      x509.KeyUsageCertSign,
	"crl_sign":           x509.KeyUsageCRLSign,
	"encipher_only":      x509.KeyUsageEncipherOnly,
	"decipher_only":      x509.KeyUsageDecipherOnly,
}

var extendedKeyUsageLookup = map[string]x509.ExtKeyUsage{
	"client_auth":      x509.ExtKeyUsageClientAuth,
	"server_auth":      x509.ExtKeyUsageServerAuth,
	"code_signing":     x509.ExtKeyUsageCodeSigning,
	"email_protection": x509.ExtKeyUsageEmailProtection,
	"timestamping":     x509.ExtKeyUsageTimeStamping,
}

var signatureAlgorithmLookup = map[string]x509.SignatureAlgorithm{
	"md5":           x509.MD5WithRSA,
	"md5-rsa":       x509.MD5WithRSA,
	"sha1":          x509.SHA1WithRSA,
	"sha1-rsa":      x509.SHA1WithRSA,
	"sha256":        x509.SHA256WithRSA,
	"sha256-rsa":    x509.SHA256WithRSA,
	"sha384":        x509.SHA384WithRSA,
	"sha384-rsa":    x509.SHA384WithRSA,
	"sha512":        x509.SHA512WithRSA,
	"sha512-rsa":    x509.SHA512WithRSA,
	"sha256-rsapss": x509.SHA256WithRSAPSS,
	"sha384-rsapss": x509.SHA384WithRSAPSS,
	"sha512-rsapss": x509.SHA512WithRSAPSS,
	"dsa-sha1":      x509.DSAWithSHA1,
	"dsa-sha256":    x509.DSAWithSHA256,
	"ecdsa-sha1":    x509.ECDSAWithSHA1,
	"ecdsa-sha256":  x509.ECDSAWithSHA256,
	"ecdsa-sha384":  x509.ECDSAWithSHA384,
	"ecdsa-sha512":  x509.ECDSAWithSHA512,
	"ed25519":       x509.PureEd25519,
	"pure-ed25519":  x509.PureEd25519,
}

func isNoKeyUsage(in string) bool {
	return in == "none" || in == "no"
}

func HandleJointKeyUsages(usages []string) (ku x509.KeyUsage, eku []x509.ExtKeyUsage, err error) {
	for i := range usages {
		usages[i] = strings.ReplaceAll(
			strings.ReplaceAll(
				strings.ToLower(usages[i]), "-", "_",
			), " ", "_",
		)
	}

	sort.Strings(usages)
	uniqUsages := []string{}
	if len(usages) > 0 {
		uniqUsages = append(uniqUsages, usages[0])
	}

	var hasNoKeyUsage bool
	for i := 1; i < len(usages); i++ {
		if usages[i] != usages[i-1] {
			uniqUsages = append(uniqUsages, usages[i])
		}
	}

	usages = uniqUsages
	for _, usage := range usages {
		if isNoKeyUsage(usage) {
			hasNoKeyUsage = true
		}
	}
	if hasNoKeyUsage {
		if len(usages) > 1 {
			err = fmt.Errorf("cannot specify not to have key usages and also to use specific key usages")
		}

		return
	}

	keyUsageStrs, rest := keyUsages(usages)
	extKeyUsageStrs, rest := extendedKeyUsages(rest)
	if len(rest) > 0 {
		err = fmt.Errorf("unknown key usage string(s): `%s'", strings.Join(rest, "', `"))
		return
	}

	ku, err = translateKeyUsage(keyUsageStrs)
	if err != nil {
		return
	}

	eku, err = translateExtendedKeyUsage(extKeyUsageStrs)
	return
}

func keyUsages(usages []string) (keyUsages []string, rest []string) {
	for _, usage := range usages {
		if _, found := keyUsageLookup[strings.ToLower(usage)]; !found {
			rest = append(rest, usage)
		} else {
			keyUsages = append(keyUsages, usage)
		}
	}

	return
}

func extendedKeyUsages(usages []string) (extKeyUsages []string, rest []string) {
	for _, usage := range usages {
		if _, found := extendedKeyUsageLookup[strings.ToLower(usage)]; !found {
			rest = append(rest, usage)
		} else {
			extKeyUsages = append(extKeyUsages, usage)
		}
	}

	return
}

func translateKeyUsage(input []string) (keyUsage x509.KeyUsage, err error) {
	for _, usage := range input {
		var thisKeyUsage x509.KeyUsage
		var found bool
		if thisKeyUsage, found = keyUsageLookup[usage]; !found {
			err = fmt.Errorf("`%s' is not a valid key usage", usage)
			return
		}

		keyUsage = keyUsage | thisKeyUsage
	}

	return
}

func translateExtendedKeyUsage(input []string) (extendedKeyUsage []x509.ExtKeyUsage, err error) {
	for _, extUsage := range input {
		var thisExtKeyUsage x509.ExtKeyUsage
		var found bool
		if thisExtKeyUsage, found = extendedKeyUsageLookup[extUsage]; !found {
			err = fmt.Errorf("`%s' is not a valid extended key usage", extUsage)
			return
		}
		extendedKeyUsage = append(extendedKeyUsage, thisExtKeyUsage)
	}
	return
}

func TranslateSignatureAlgorithm(signatureAlgorithm string) (sigAlgo x509.SignatureAlgorithm, err error) {
	var found bool
	sigAlgo, found = signatureAlgorithmLookup[signatureAlgorithm]
	if !found {
		err = fmt.Errorf("%s is not a supported signature algorithm", signatureAlgorithm)
	}

	return
}

func NewCertificate(subj string, names, keyUsage []string, signatureAlgorithm string, spec KeySpec) (*X509, error) {
	//The subject parse stays ahead of the key draw, so a malformed subject
	// is refused before seconds of RSA generation are spent on it.
	if _, err := ParseSubject(subj); err != nil {
		return nil, err
	}

	key, err := GenerateKey(spec)
	if err != nil {
		return nil, fmt.Errorf("key generation failed: %w", err)
	}

	return NewCertificateWithKey(subj, names, keyUsage, signatureAlgorithm, key)
}

// NewCertificateWithKey builds the certificate around a private key the
// caller already holds -- one generated while the signing CA was being
// fetched, rather than by NewCertificate above.
func NewCertificateWithKey(subj string, names, keyUsage []string, signatureAlgorithm string, key crypto.Signer) (*X509, error) {
	name, err := ParseSubject(subj)
	if err != nil {
		return nil, err
	}

	ips, domains, emails := CategorizeSANs(names)

	ku, eku, err := HandleJointKeyUsages(keyUsage)
	if err != nil {
		return nil, err
	}

	pubKeyAlgo, _, err := algoForKey(key)
	if err != nil {
		return nil, err
	}

	// Leave SignatureAlgorithm unset when the user did not request one: Sign()
	// derives the correct algorithm from the signing CA key, which differs from
	// the subject key for CA-signed certs (e.g. an RSA CA signing an ECDSA
	// leaf). A user-supplied algorithm is recorded as-is and validated against
	// the actual signer in Sign(), not the subject key.
	var translatedSigAlgo x509.SignatureAlgorithm
	if signatureAlgorithm != "" {
		translatedSigAlgo, err = TranslateSignatureAlgorithm(signatureAlgorithm)
		if err != nil {
			return nil, err
		}
	}

	return &X509{
		PrivateKey: key,
		Certificate: &x509.Certificate{
			SignatureAlgorithm: translatedSigAlgo,
			PublicKeyAlgorithm: pubKeyAlgo,
			Subject:            name,
			DNSNames:           domains,
			EmailAddresses:     emails,
			IPAddresses:        ips,
			KeyUsage:           ku,
			ExtKeyUsage:        eku,
			/* ExtraExtensions */
		},
	}, nil
}

func (x X509) Validate() error {
	if x.PrivateKey == nil {
		return fmt.Errorf("no private key to validate against the certificate")
	}

	// Every standard public key type (*rsa.PublicKey, *ecdsa.PublicKey,
	// ed25519.PublicKey) implements Equal, which compares both the key type
	// and its value. This avoids reaching into deprecated raw coordinates.
	type equatableKey interface {
		Equal(crypto.PublicKey) bool
	}

	certPub, ok := x.Certificate.PublicKey.(equatableKey)
	if !ok {
		return fmt.Errorf("unsupported public key algorithm in certificate: %T", x.Certificate.PublicKey)
	}

	if !certPub.Equal(x.PrivateKey.Public()) {
		return fmt.Errorf("private key does not match the certificate's public key")
	}

	return nil
}

func (x X509) CheckStrength(bits ...int) error {
	if len(bits) == 0 {
		return nil
	}

	var effectiveBits int
	switch k := x.PrivateKey.(type) {
	case *rsa.PrivateKey:
		effectiveBits = k.N.BitLen()
	case *ecdsa.PrivateKey:
		effectiveBits = k.Curve.Params().BitSize
	case ed25519.PrivateKey:
		effectiveBits = 256
	default:
		return fmt.Errorf("unsupported private key type %T for strength check", x.PrivateKey)
	}

	for _, b := range bits {
		if effectiveBits == b {
			return nil
		}
	}
	return fmt.Errorf("key is %d bits (acceptable: %v)", effectiveBits, bits)
}

func (x X509) IsCA() bool {
	return x.Certificate.IsCA && x.Certificate.BasicConstraintsValid
}

// CanSignCRL reports whether x's key usages let it sign a revocation list. A
// certificate that states none at all is not restricted (RFC 5280, section
// 4.2.1.3).
func (x X509) CanSignCRL() bool {
	usage := x.Certificate.KeyUsage
	return usage == 0 || usage&x509.KeyUsageCRLSign != 0
}

func (x X509) Expired() bool {
	now := time.Now()
	return now.After(x.Certificate.NotAfter) || now.Before(x.Certificate.NotBefore)
}

func (x X509) ValidForIP(ip net.IP) bool {
	for _, valid := range x.Certificate.IPAddresses {
		if valid.Equal(ip) {
			return true
		}
	}
	return false
}

func (x X509) ValidForDomain(domain string) bool {
	for _, valid := range x.Certificate.DNSNames {
		if strings.HasPrefix(valid, "*.") {
			a := strings.Split(valid, ".")
			b := strings.Split(domain, ".")
			for len(a) > 0 && len(b) > 0 && a[0] == "*" {
				a = a[1:]
				b = b[1:]
			}
			//A wildcard with more labels than the domain does not cover it,
			// which leaves the rest of the names still to be asked.
			if len(a) == 0 || len(b) == 0 || a[0] == "*" {
				continue
			}

			if strings.EqualFold(strings.Join(a, "."), strings.Join(b, ".")) {
				return true
			}
		} else {
			if strings.EqualFold(valid, domain) {
				return true
			}
		}
	}
	return false
}

func (x X509) ValidForEmail(email string) bool {
	for _, valid := range x.Certificate.EmailAddresses {
		if valid == email {
			return true
		}
	}
	return false
}

func (x X509) ValidFor(names ...string) (bool, error) {
	ips, domains, emails := CategorizeSANs(names)

	for _, ip := range ips {
		if !x.ValidForIP(ip) {
			return false, fmt.Errorf("certificate is not valid for IP '%s'", ip)
		}
	}

	for _, domain := range domains {
		if !x.ValidForDomain(domain) {
			return false, fmt.Errorf("certificate is not valid for DNS domain '%s'", domain)
		}
	}

	for _, email := range emails {
		if !x.ValidForEmail(email) {
			return false, fmt.Errorf("certificate is not valid for email address '%s'", email)
		}
	}

	return true, nil
}

func (x *X509) MakeCA() {
	x.Certificate.BasicConstraintsValid = true
	x.Certificate.IsCA = true
	x.Certificate.MaxPathLen = 1
	x.Serial = big.NewInt(1)
	x.CRL = &x509.RevocationList{
		RevokedCertificateEntries: make([]x509.RevocationListEntry, 0),
		Number:                    big.NewInt(0),
	}
}

func (x X509) Secret() (*Secret, error) {
	s := NewSecret()

	cert := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: x.Certificate.Raw,
	}))
	//A certificate attribute may hold the issuers above it as well as the
	// certificate itself, and reading one keeps them. Writing only the
	// leading certificate would drop the rest of the chain from the secret
	// every time anything saved it — issuing under a CA, revoking, or
	// regenerating a revocation list all write the authority back.
	for _, issuer := range x.Intermediaries {
		cert += string(pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: issuer.Raw,
		}))
	}
	key, err := marshalPrivateKeyPEM(x.PrivateKey)
	if err != nil {
		return s, err
	}

	err = s.Set("certificate", cert, false)
	if err != nil {
		return s, err
	}
	err = s.Set("key", key, false)
	if err != nil {
		return s, err
	}
	err = s.Set("combined", cert+key, false)
	if err != nil {
		return s, err
	}

	if x.IsCA() {
		//A CA with no counter was made somewhere else, and what it has
		// numbered so far is not known. Counting on from a random number
		// keeps clear of that; counting from one would give two of its
		// certificates the same serial, and revoking either would revoke
		// both.
		if x.Serial == nil {
			start, err := rand.Int(rand.Reader, maxFirstSerial)
			if err != nil {
				return s, err
			}
			x.Serial = start.Add(start, big.NewInt(1))
		}

		err = s.Set("serial", x.Serial.Text(16), false)
		if err != nil {
			return s, err
		}

		if x.CRL == nil {
			x.CRL = &x509.RevocationList{
				RevokedCertificateEntries: make([]x509.RevocationListEntry, 0),
				Number:                    big.NewInt(0),
			}
		}
		if x.CRL.RevokedCertificateEntries == nil {
			x.CRL.RevokedCertificateEntries = make([]x509.RevocationListEntry, 0)
		}
		// Ensure issuer has SubjectKeyId populated, required by CreateRevocationList.
		if len(x.Certificate.SubjectKeyId) == 0 {
			if kid, kidErr := getKeyIDFromPublicKey(x.PrivateKey.Public()); kidErr == nil {
				x.Certificate.SubjectKeyId = kid
			}
		}
		//RFC 5280 asks each CRL an issuer publishes to carry a number above
		// the last one, and this method publishes a new CRL every time it
		// runs. Reusing the stored number shipped every one of them as
		// number one, so a relying party that keeps the highest-numbered
		// CRL it has seen would never take a later one — including the one
		// that carried a revocation.
		next := big.NewInt(1)
		if x.CRL.Number != nil {
			next = next.Add(next, x.CRL.Number)
		}
		x.CRL.Number = next

		now := time.Now()
		template := &x509.RevocationList{
			RevokedCertificateEntries: x.CRL.RevokedCertificateEntries,
			Number:                    next,
			ThisUpdate:                now,
			NextUpdate:                now.Add(10 * 365 * 24 * time.Hour),
		}
		if !x.CanSignCRL() {
			return s, fmt.Errorf("a certificate authority needs the crl_sign key usage to sign its revocation list")
		}
		//Go asks to see the usage even on a certificate that is allowed
		// everything because it states nothing, so it is shown a copy that
		// has it. The certificate being saved stays as it is.
		issuer := *x.Certificate
		issuer.KeyUsage |= x509.KeyUsageCRLSign
		b, err := x509.CreateRevocationList(rand.Reader, template, &issuer, x.PrivateKey)
		if err != nil {
			return s, err
		}
		err = s.Set("crl", string(pem.EncodeToMemory(&pem.Block{
			Type:  "X509 CRL",
			Bytes: b,
		})), false)
		if err != nil {
			return s, err
		}
	}

	return s, nil
}

func (ca *X509) SaveTo(v *Vault, path string) error {
	s, err := ca.Secret()
	if err != nil {
		return err
	}
	return v.Write(path, s)
}

var maxSerial = big.NewInt(0).Exp(big.NewInt(2), big.NewInt(159), nil)

// maxFirstSerial bounds where the counter of a CA that arrived without one
// starts, well short of maxSerial so that it does not wrap.
var maxFirstSerial = big.NewInt(0).Exp(big.NewInt(2), big.NewInt(128), nil)

// nextSerial advances the CA's issuance counter one serial, wrapping at
// maxSerial. A wrap that lands on zero advances once more: RFC 5280 does
// not allow a zero serial, and a revocation entry could never name a
// certificate carrying one. The counter must be non-nil; Sign and
// ReserveSerials' callers route counterless authorities to random serials
// instead.
func (ca *X509) nextSerial() *big.Int {
	ca.Serial.Add(ca.Serial, big.NewInt(1))
	ca.Serial.Mod(ca.Serial, maxSerial)
	if ca.Serial.Sign() == 0 {
		ca.Serial.SetInt64(1)
	}
	//Take a copy rather than hand out the counter. Revoke records the
	// number it is handed by reference, and a certificate holding the
	// counter itself would see its serial move every time the CA issued
	// anything else.
	return new(big.Int).Set(ca.Serial)
}

// ReserveSerials draws n serials from the CA's counter, one increment at
// a time, and leaves the counter on the last one drawn. Drawing ahead of
// signing lets a batch persist the advanced counter once, before any
// certificate carrying a reserved number is written: a crash after that
// one write burns unused numbers, which is harmless, rather than leaving
// certificates the counter does not account for. The numbers are handed
// to SignWithSerial, one per certificate.
func (ca *X509) ReserveSerials(n int) []*big.Int {
	serials := make([]*big.Int, n)
	for i := range serials {
		serials[i] = ca.nextSerial()
	}
	return serials
}

func (ca *X509) Sign(x *X509, ttl time.Duration) error {
	//A certificate signing itself, and an authority that has no counter yet,
	// take a random serial rather than a counted one. Saving the authority
	// gives it a counter.
	var serial *big.Int
	if ca.Serial != nil && ca != x {
		serial = ca.nextSerial()
	}
	return ca.SignWithSerial(x, ttl, serial)
}

// SignWithSerial signs x under ca with a serial the caller already drew
// via ReserveSerials, leaving the counter alone -- the draw happened at
// reservation. A nil serial draws a random one instead, which is how Sign
// serves a self-signed certificate or a counterless authority.
func (ca *X509) SignWithSerial(x *X509, ttl time.Duration, serial *big.Int) error {
	if serial == nil {
		random, err := rand.Int(rand.Reader, maxSerial)
		if err != nil {
			return err
		}
		serial = random
	}
	//A copy, not the caller's number: the reservation slice stays the
	// caller's to reuse, and the certificate's serial must not move with it.
	x.Certificate.SerialNumber = new(big.Int).Set(serial)

	x.Certificate.NotBefore = time.Now()
	x.Certificate.NotAfter = time.Now().Add(ttl)

	// A certificate's SignatureAlgorithm describes how its issuer (the CA)
	// signs it, so it must be compatible with the CA's key — not the subject
	// key. When unset, derive the CA key's default (covers the common case and
	// cross-family signing, e.g. an RSA CA signing an ECDSA leaf). When the
	// user explicitly requested an algorithm the CA key cannot produce, fail
	// loudly rather than silently substituting a different one.
	if x.Certificate.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		_, defaultSigAlgo, err := algoForKey(ca.PrivateKey)
		if err != nil {
			return err
		}
		x.Certificate.SignatureAlgorithm = defaultSigAlgo
	} else if err := validateSigAlgoForKey(ca.PrivateKey, x.Certificate.SignatureAlgorithm); err != nil {
		return fmt.Errorf("requested signature algorithm is not compatible with the signing CA key: %w", err)
	}

	//Signing itself with a key it did not have before: the certificate being
	// replaced still carries the public key of the key that is going away, and
	// both the authority key identifier and the signature have to name the key
	// doing the signing. Left alone, the result claims to be self-signed while
	// carrying a signature that only the discarded key can account for, and
	// nothing can verify it.
	//
	// The subject key identifier is settled first: whether to keep the one the
	// certificate has turns on the public key it arrived with, and the
	// authority key identifier of a certificate signing itself is a copy of it.
	x.Certificate.SubjectKeyId = x.subjectKeyID()
	if ca == x {
		ca.Certificate.PublicKey = x.PrivateKey.Public()
	}

	x.Certificate.AuthorityKeyId = ca.getKeyID()
	//Signed from a copy, so that signing x again, under a CA that may by then
	// be another, starts from what x came with.
	template := *x.Certificate
	moved := x.movesTo(ca)
	if moved {
		template.CRLDistributionPoints = nil
		template.OCSPServer = nil
		template.IssuingCertificateURL = nil
	}
	template.ExtraExtensions = x.carriedExtensions(moved)
	raw, err := x509.CreateCertificate(rand.Reader, &template, ca.Certificate, x.PrivateKey.Public(), ca.PrivateKey)
	if err != nil {
		return err
	}
	x.Certificate.Raw = raw
	return nil
}

// extensionsNotCarried are the extensions a certificate does not take along
// when it is signed again.
var extensionsNotCarried = []asn1.ObjectIdentifier{
	//Written by Go from the fields of the certificate.
	{2, 5, 29, 14},              // subject key identifier
	{2, 5, 29, 15},              // key usage
	{2, 5, 29, 19},              // basic constraints
	{2, 5, 29, 31},              // CRL distribution points
	{2, 5, 29, 32},              // certificate policies
	{2, 5, 29, 35},              // authority key identifier
	{2, 5, 29, 37},              // extended key usage
	{1, 3, 6, 1, 5, 5, 7, 1, 1}, // authority information access

	//True only of the key or the signature the certificate had.
	{2, 5, 29, 16},                     // private key usage period
	{2, 5, 29, 72},                     // alternative public key
	{2, 5, 29, 73},                     // alternative signature algorithm
	{2, 5, 29, 74},                     // alternative signature
	{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, // signed certificate timestamps
	{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, // precertificate poison
	{1, 3, 6, 1, 4, 1, 311, 21, 1},     // Microsoft CA version
	{1, 3, 6, 1, 4, 1, 311, 21, 2},     // Microsoft previous CA certificate hash
}

// extensionsOfTheIssuer are the extensions that describe the CA a certificate
// is from, besides the ones Go writes, and are not true of another.
var extensionsOfTheIssuer = []asn1.ObjectIdentifier{
	{2, 5, 29, 18}, // issuer alternative name
	{2, 5, 29, 46}, // freshest CRL
}

// movesTo reports whether having ca sign x takes it away from the CA it came
// from. A new certificate came from none.
func (x *X509) movesTo(ca *X509) bool {
	if len(x.Certificate.RawIssuer) == 0 {
		return false
	}
	if ca == x {
		return !x.wasSelfSigned
	}
	return !x.IssuedBy(ca)
}

// carriedExtensions returns the extensions to write into the next certificate
// signed from x besides the ones Go makes from its fields. They are the ones
// Go knows nothing about, such as OCSP must-staple, which it parses into
// Extensions and, on its own, leaves out of what it creates. The ones that
// describe the issuer stay behind when x has moved to another.
//
// Name constraints are among them, although Go does have fields for those. The
// fields cover only some kinds of names, and a CA must not lose the others,
// which limit what it may issue. Go does not write its own version of an
// extension that is given to it whole, so the original goes in as it was.
// Alternative names go the same way when some are of a kind Go has no field
// for; SetNames is how to replace those.
func (x *X509) carriedExtensions(moved bool) []pkix.Extension {
	carried := slices.Clone(x.Certificate.ExtraExtensions)
	for _, ext := range x.Certificate.Extensions {
		if slices.ContainsFunc(extensionsNotCarried, ext.Id.Equal) {
			continue
		}
		if moved && slices.ContainsFunc(extensionsOfTheIssuer, ext.Id.Equal) {
			continue
		}
		if ext.Id.Equal(subjectAltName) && len(otherNameKinds(ext.Value)) == 0 {
			continue
		}
		if slices.ContainsFunc(carried, func(e pkix.Extension) bool { return e.Id.Equal(ext.Id) }) {
			continue
		}
		carried = append(carried, ext)
	}
	return carried
}

var (
	subjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	netscapeCertType = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 1}
)

// SetKeyUsages makes usages the key usages, extended ones included, x is to
// have when it is signed again. The Netscape certificate type goes with the
// old ones: it says the same in another way, and clients that read it would
// go on holding the certificate to it.
func (x *X509) SetKeyUsages(usages []string) error {
	usage, extended, err := HandleJointKeyUsages(usages)
	if err != nil {
		return err
	}
	x.Certificate.KeyUsage, x.Certificate.ExtKeyUsage = usage, extended
	x.dropExtension(netscapeCertType)
	return nil
}

// SetNames makes names all the alternative names x is to have when it is
// signed again. Those of a kind that cannot be given here go along with the
// rest, and what kinds they were is returned.
func (x *X509) SetNames(names []string) (dropped []string) {
	c := x.Certificate
	c.IPAddresses, c.DNSNames, c.EmailAddresses = CategorizeSANs(names)
	c.URIs = nil
	for _, ext := range c.Extensions {
		if ext.Id.Equal(subjectAltName) {
			dropped = append(dropped, otherNameKinds(ext.Value)...)
		}
	}
	x.dropExtension(subjectAltName)
	return dropped
}

// dropExtension leaves the extension id out of what x takes along when it is
// signed again. The list is replaced rather than changed, since a copy of the
// certificate may share it.
func (x *X509) dropExtension(id asn1.ObjectIdentifier) {
	x.Certificate.Extensions = slices.DeleteFunc(slices.Clone(x.Certificate.Extensions),
		func(e pkix.Extension) bool { return e.Id.Equal(id) })
}

// generalNameKinds are the kinds of names RFC 5280 defines, by their tag.
var generalNameKinds = []string{
	"otherName", "rfc822Name", "dNSName", "x400Address", "directoryName",
	"ediPartyName", "uniformResourceIdentifier", "iPAddress", "registeredID",
}

// otherNameKinds returns the kinds of names in the value of an alternative
// name extension that Go has no field for, each once.
func otherNameKinds(value []byte) []string {
	var kinds []string
	der := cryptobyte.String(value)
	if !der.ReadASN1(&der, cryptobyte_asn1.SEQUENCE) {
		return nil
	}
	for !der.Empty() {
		var name cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !der.ReadAnyASN1(&name, &tag) {
			break
		}
		switch tag {
		case cryptobyte_asn1.Tag(1).ContextSpecific(), cryptobyte_asn1.Tag(2).ContextSpecific(),
			cryptobyte_asn1.Tag(6).ContextSpecific(), cryptobyte_asn1.Tag(7).ContextSpecific():
			continue
		}
		kind := fmt.Sprintf("unknown (tag %d)", tag&0x1f)
		if number := int(tag & 0x1f); number < len(generalNameKinds) {
			kind = generalNameKinds[number]
		}
		if !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// subjectKeyID returns the identifier for the key x is about to be certified
// for. One already there for that key is kept, whoever derived it: every
// certificate a CA has issued names the CA by it, and renewing the CA with
// another would leave them all without an issuer that openssl can find.
func (x *X509) subjectKeyID() []byte {
	current, ok := x.Certificate.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if ok && len(x.Certificate.SubjectKeyId) > 0 && current.Equal(x.PrivateKey.Public()) {
		return x.Certificate.SubjectKeyId
	}
	//A key of a type safe derives no identifier for goes without one.
	id, _ := getKeyIDFromPublicKey(x.PrivateKey.Public())
	return id
}

func (cert *X509) getKeyID() []byte {
	if len(cert.Certificate.SubjectKeyId) > 0 {
		return cert.Certificate.SubjectKeyId
	}

	if cert.Certificate.PublicKey != nil {
		ret, err := getKeyIDFromPublicKey(cert.Certificate.PublicKey)
		if err == nil {
			return ret
		}
	}
	return nil
}

func getKeyIDFromPublicKey(key any) ([]byte, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		// Preserved for backward compatibility: SHA1 over the PKCS#1 DER.
		// Existing RSA certs in Vault depend on this SubjectKeyId derivation.
		kASN1 := x509.MarshalPKCS1PublicKey(k)
		sum := sha1.Sum(kASN1) // #nosec G401 - SHA1 used for certificate fingerprint calculation per RFC standard
		return sum[:], nil

	case *ecdsa.PublicKey, ed25519.PublicKey:
		// SHA1 over the whole SubjectPublicKeyInfo DER. RFC 5280 method 1
		// hashes only the public key inside it, so what openssl derives for
		// the same key is different. Preserved all the same, because the CAs
		// safe has made are already named this way in what they issued.
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal public key for key id: %w", err)
		}
		sum := sha1.Sum(der) // #nosec G401 - SHA1 used for certificate fingerprint calculation per RFC standard
		return sum[:], nil

	default:
		return nil, fmt.Errorf("unsupported public key algorithm")
	}
}

func (ca *X509) Revoke(cert *X509) {
	if ca.HasRevoked(cert) {
		return
	}

	//A CA read back out of the Vault carries no revocation list unless one
	// was stored alongside it. Secret() writes a fresh list in that case, so
	// starting one here keeps the first revocation from being dropped.
	if ca.CRL == nil {
		ca.CRL = &x509.RevocationList{
			RevokedCertificateEntries: make([]x509.RevocationListEntry, 0),
			Number:                    big.NewInt(0),
		}
	}

	ca.CRL.RevokedCertificateEntries = append(ca.CRL.RevokedCertificateEntries, x509.RevocationListEntry{
		SerialNumber:   cert.Certificate.SerialNumber,
		RevocationTime: time.Now(),
	})
}

func (ca *X509) HasRevoked(cert *X509) bool {
	//A certificate with no revocation list has revoked nothing. The list is
	// absent from anything that is not a CA, and reading a secret as a
	// certificate does not require one, so this is reachable with any path
	// the caller names as a signing authority.
	if ca.CRL == nil {
		return false
	}

	for _, rvk := range ca.CRL.RevokedCertificateEntries {
		if rvk.SerialNumber.Cmp(cert.Certificate.SerialNumber) == 0 {
			return true
		}
	}
	return false
}

func (c *X509) FormatSerial() string {
	serial := big.NewInt(0).Set(c.Certificate.SerialNumber)
	serialHex := []byte(fmt.Sprintf("%040x", serial))
	colonByte := []byte(":")[0]
	ret := []byte{}
	for i := range 40 / 2 {
		ret = append(ret, serialHex[i*2], serialHex[(i*2)+1], colonByte)
	}
	//cutoff last colon
	return string(ret[:59])
}

func (c *X509) ExpiryString() string {
	return c.Certificate.NotAfter.Format("Jan 02 2006 15:04 MST")
}
