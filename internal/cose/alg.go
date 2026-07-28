package cose

import (
	"encoding/asn1"
	"fmt"
	"math/big"
)

type ecdsaSig struct{ R, S *big.Int }

// ECDSASigToRaw converts an ASN.1 DER-encoded ECDSA signature into the raw
// r||s concatenation of fixed-width big-endian coordinates, each coordLen
// bytes long.
func ECDSASigToRaw(der []byte, coordLen int) ([]byte, error) {
	var sig ecdsaSig
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("cose: bad ECDSA ASN.1 signature: %w", err)
	}
	if sig.R.Sign() < 0 || sig.S.Sign() < 0 {
		return nil, fmt.Errorf("cose: negative ECDSA signature component")
	}
	if sig.R.BitLen() > coordLen*8 || sig.S.BitLen() > coordLen*8 {
		return nil, fmt.Errorf("cose: ECDSA signature component exceeds %d-byte width", coordLen)
	}
	raw := make([]byte, 2*coordLen)
	sig.R.FillBytes(raw[:coordLen])
	sig.S.FillBytes(raw[coordLen:])
	return raw, nil
}

// ECDSARawToSig splits a raw r||s ECDSA signature into its r and s
// components.
func ECDSARawToSig(raw []byte) (r, s *big.Int, err error) {
	if len(raw)%2 != 0 || len(raw) == 0 {
		return nil, nil, fmt.Errorf("cose: raw ECDSA signature length %d invalid", len(raw))
	}
	h := len(raw) / 2
	return new(big.Int).SetBytes(raw[:h]), new(big.Int).SetBytes(raw[h:]), nil
}
