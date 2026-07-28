package vical

import (
	"crypto"
	"crypto/rand"
	"fmt"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

// Sign builds the VICAL and signs it, returning untagged COSE_Sign1 bytes. It is the usual
// entry point; use the package-level Sign function when you already hold a *VICAL (for
// example one obtained from Verify or Decode and then modified).
func (b *Builder) Sign(signer crypto.Signer, chain [][]byte) ([]byte, error) {
	v, err := b.Build()
	if err != nil {
		return nil, err
	}
	return Sign(v, signer, chain)
}

// Sign encodes v as CBOR and signs it with signer, returning the untagged COSE_Sign1 bytes
// with chain carried in the x5chain unprotected header. chain is leaf-first: the signer's own
// certificate first, then any intermediates. The COSE algorithm is chosen from signer's key
// type (ES256/384/512 for ECDSA P-256/384/521, EdDSA for Ed25519). Sign does NOT validate the
// signer certificate against the mdlVICAL profile — Verify does — so for the result to verify,
// the signer certificate must carry the MDLVICALExtKeyUsageOID extended key usage and the
// content-commitment key usage (see ISO/IEC 18013-5 Table C.1).
func Sign(v *VICAL, signer crypto.Signer, chain [][]byte) ([]byte, error) {
	alg, err := algForKey(signer.Public())
	if err != nil {
		return nil, err
	}
	payload, err := v.MarshalCBOR()
	if err != nil {
		return nil, err
	}
	protected, err := cose.EncodeProtected(alg.ID)
	if err != nil {
		return nil, err
	}
	tbs, err := cose.SigStructure(protected, payload)
	if err != nil {
		return nil, err
	}

	var signature []byte
	if alg.hash == 0 {
		signature, err = signer.Sign(rand.Reader, tbs, crypto.Hash(0))
	} else {
		h := alg.hash.New()
		h.Write(tbs)
		var der []byte
		der, err = signer.Sign(rand.Reader, h.Sum(nil), alg.hash)
		if err == nil {
			signature, err = cose.ECDSASigToRaw(der, alg.coordLen)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("vical: signing: %w", err)
	}
	return cose.Encode(protected, cose.Headers{Alg: alg.ID, X5Chain: chain}, payload, signature)
}
