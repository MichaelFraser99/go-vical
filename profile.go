package vical

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

// ErrProfile indicates the signer certificate does not conform to the mdlVICAL
// signer-certificate profile of ISO/IEC 18013-5 Table C.1.
var ErrProfile = errors.New("vical: signer certificate profile violation")

var oidEKUmdlVICAL = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 8}

// MDLVICALExtKeyUsageOID returns the Extended Key Usage OID (1.0.18013.5.1.8) that a VICAL
// signer certificate must carry per ISO/IEC 18013-5 Table C.1. Set it on a signer certificate
// template's UnknownExtKeyUsage field (and set KeyUsageContentCommitment in KeyUsage) so that
// Verify accepts the certificate.
func MDLVICALExtKeyUsageOID() asn1.ObjectIdentifier {
	return append(asn1.ObjectIdentifier(nil), oidEKUmdlVICAL...)
}

func checkProfile(cert *x509.Certificate, coseAlg int64) error {
	var problems []string

	hasEKU := false
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(oidEKUmdlVICAL) {
			hasEKU = true
			break
		}
	}
	if !hasEKU {
		problems = append(problems, "missing mdlVICAL extended key usage (OID 1.0.18013.5.1.8)")
	}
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
