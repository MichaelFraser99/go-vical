package vical

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

// ErrSignature indicates the COSE_Sign1 signature did not verify against the signer certificate.
var ErrSignature = errors.New("vical: signature verification failed")

// ErrMalformed indicates the COSE_Sign1 envelope or the VICAL payload could not be parsed.
var ErrMalformed = errors.New("vical: malformed VICAL")

// VerifiedSigner reports the certificate that signed a verified VICAL and, once chain
// validation runs, the chain built to a trusted root.
type VerifiedSigner struct {
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
}

type verifyConfig struct {
	algs map[int64]Algorithm
	at   time.Time
}

// VerifyOption configures Verify.
type VerifyOption func(*verifyConfig)

// WithAlgorithm registers an additional COSE algorithm (e.g. a brainpool or Ed448
// implementation) for verification, keyed by its COSE algorithm identifier. Built-in
// algorithm identifiers cannot be overridden; registering one is a no-op. This affects
// Verify only: Sign always uses a built-in algorithm derived from the signer's key type,
// so there is no way to publish a VICAL under a registered custom algorithm.
func WithAlgorithm(a Algorithm) VerifyOption {
	return func(c *verifyConfig) {
		if _, builtin := builtinAlgorithms[a.ID]; !builtin {
			c.algs[a.ID] = a
		}
	}
}

// At sets the time at which signer-certificate validity is evaluated (default: now).
func At(t time.Time) VerifyOption {
	return func(c *verifyConfig) { c.at = t }
}

// Verify parses an untagged COSE_Sign1-wrapped VICAL and fully validates it: it verifies the
// signature against the signer certificate carried in the x5chain header, checks the signer
// certificate against the VICAL profile, builds and validates the certificate chain to roots
// within the validity window (at the time set by At, default now), and returns the decoded VICAL.
func Verify(sign1 []byte, roots *x509.CertPool, opts ...VerifyOption) (*VICAL, *VerifiedSigner, error) {
	cfg := &verifyConfig{algs: defaultAlgorithms(), at: time.Now()}
	for _, o := range opts {
		o(cfg)
	}
	msg, err := cose.Decode(sign1)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(msg.X5Chain) == 0 {
		return nil, nil, fmt.Errorf("%w: missing x5chain", ErrMalformed)
	}
	signerCert, err := x509.ParseCertificate(msg.X5Chain[0])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: signer certificate: %v", ErrMalformed, err)
	}
	alg, ok := cfg.algs[msg.Alg]
	if !ok || alg.verify == nil {
		return nil, nil, fmt.Errorf("%w: COSE algorithm %d", ErrUnsupportedAlgorithm, msg.Alg)
	}
	tbs, err := cose.SigStructure(msg.Protected, msg.Payload)
	if err != nil {
		return nil, nil, err
	}
	if err := alg.verify(signerCert.PublicKey, tbs, msg.Signature); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	if err := checkProfile(signerCert, msg.Alg); err != nil {
		return nil, nil, err
	}
	builtChain, err := buildChain(signerCert, msg.X5Chain, roots, cfg.at)
	if err != nil {
		return nil, nil, err
	}
	v, err := Decode(msg.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if v.NotAfter != nil && cfg.at.After(*v.NotAfter) {
		return nil, nil, fmt.Errorf("%w: VICAL expired (notAfter %s)", ErrMalformed, v.NotAfter.Format(time.RFC3339))
	}
	return v, &VerifiedSigner{Certificate: signerCert, Chain: builtChain}, nil
}
