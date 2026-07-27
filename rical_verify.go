package vical

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

func checkRICALProfile(cert *x509.Certificate, coseAlg int64) error {
	var problems []string
	if cert.KeyUsage&x509.KeyUsageContentCommitment == 0 {
		problems = append(problems, "missing content-commitment key usage")
	}
	if _, builtin := builtinAlgorithms[coseAlg]; builtin {
		alg, err := algForKey(cert.PublicKey)
		if err != nil {
			problems = append(problems, fmt.Sprintf("unsupported certificate key: %v", err))
		} else if alg.ID != coseAlg {
			problems = append(problems, fmt.Sprintf("certificate key type does not match COSE algorithm %d", coseAlg))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrProfile, strings.Join(problems, "; "))
	}
	return nil
}

// VerifyRICAL parses an untagged COSE_Sign1-wrapped RICAL and fully validates it: it verifies the
// signature against the signer certificate in the (protected) x5chain header, checks the signer
// certificate against the RICAL signer profile (DIS 18013-5 Table F.1), builds and validates the
// certificate chain to roots within the validity window, and returns the decoded RICAL.
func VerifyRICAL(sign1 []byte, roots *x509.CertPool, opts ...VerifyOption) (*RICAL, *VerifiedSigner, error) {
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
	if err := checkRICALProfile(signerCert, msg.Alg); err != nil {
		return nil, nil, err
	}
	builtChain, err := buildChain(signerCert, msg.X5Chain, roots, cfg.at)
	if err != nil {
		return nil, nil, err
	}
	r, err := DecodeRICAL(msg.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if r.NotAfter != nil && cfg.at.After(*r.NotAfter) {
		return nil, nil, fmt.Errorf("%w: RICAL expired (notAfter %s)", ErrMalformed, r.NotAfter.Format(time.RFC3339))
	}
	return r, &VerifiedSigner{Certificate: signerCert, Chain: builtChain}, nil
}

// TrustAnchors returns the RICALCertificateInfo entries marked as trust anchors. The returned
// values share slices with the RICAL; do not mutate them.
func (r *RICAL) TrustAnchors() []RICALCertificateInfo {
	var out []RICALCertificateInfo
	for i := range r.CertificateInfos {
		if r.CertificateInfos[i].IsTrustAnchor {
			out = append(out, r.CertificateInfos[i])
		}
	}
	return out
}

// FindBySKI returns every RICALCertificateInfo whose Subject Key Identifier equals ski. An empty
// ski matches nothing. Returned values share slices with the RICAL; do not mutate them.
func (r *RICAL) FindBySKI(ski []byte) []RICALCertificateInfo {
	var out []RICALCertificateInfo
	for i := range r.CertificateInfos {
		if len(ski) > 0 && bytes.Equal(r.CertificateInfos[i].SKI, ski) {
			out = append(out, r.CertificateInfos[i])
		}
	}
	return out
}
