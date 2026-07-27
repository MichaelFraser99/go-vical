package vical

import (
	"crypto/x509"
	"fmt"
	"strings"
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
