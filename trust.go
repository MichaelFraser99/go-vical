package vical

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ErrUntrusted indicates the signer certificate could not be validated to a trusted root.
var ErrUntrusted = errors.New("vical: signer certificate not trusted")

func buildChain(signerCert *x509.Certificate, chain [][]byte, roots *x509.CertPool, at time.Time) ([]*x509.Certificate, error) {
	if roots == nil {
		return nil, fmt.Errorf("%w: no trust roots provided", ErrUntrusted)
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: intermediate certificate: %v", ErrUntrusted, err)
		}
		intermediates.AddCert(cert)
	}
	verified, err := signerCert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUntrusted, err)
	}
	return verified[0], nil
}

// FindBySKI returns a copy of every CertificateInfo whose Subject Key Identifier equals ski,
// where ski is the value of a certificate's Subject Key Identifier extension
// (x509.Certificate.SubjectKeyId). An empty ski matches nothing. The returned values share
// their byte and string slices with the VICAL; do not mutate them.
func (v *VICAL) FindBySKI(ski []byte) []CertificateInfo {
	var out []CertificateInfo
	for i := range v.CertificateInfos {
		if len(ski) > 0 && bytes.Equal(v.CertificateInfos[i].SKI, ski) {
			out = append(out, v.CertificateInfos[i])
		}
	}
	return out
}

// FindByDocType returns a copy of every CertificateInfo whose DocType list contains docType.
// The returned values share their byte and string slices with the VICAL; do not mutate them.
func (v *VICAL) FindByDocType(docType string) []CertificateInfo {
	var out []CertificateInfo
	for i := range v.CertificateInfos {
		if slices.Contains(v.CertificateInfos[i].DocType, docType) {
			out = append(out, v.CertificateInfos[i])
		}
	}
	return out
}

// IsTrusted reports whether the VICAL lists a trust anchor for iaca under docType: a
// CertificateInfo whose Subject Key Identifier matches iaca.SubjectKeyId and whose DocType
// list contains docType. It returns false if iaca carries no Subject Key Identifier.
//
// IsTrusted is a Subject-Key-Identifier + docType lookup, NOT a cryptographic check: it does
// not verify iaca's signature or chain. Call it only with a certificate whose provenance you
// have already validated — for example the VerifiedSigner certificate from Verify, or an mdoc
// issuer certificate whose chain you validated with crypto/x509 — never with an unauthenticated
// certificate, since any certificate carrying the same Subject Key Identifier bytes would match.
func (v *VICAL) IsTrusted(iaca *x509.Certificate, docType string) bool {
	for i := range v.CertificateInfos {
		ci := &v.CertificateInfos[i]
		if len(ci.SKI) > 0 && bytes.Equal(ci.SKI, iaca.SubjectKeyId) && slices.Contains(ci.DocType, docType) {
			return true
		}
	}
	return false
}
