package vical

import (
	"crypto"
	"crypto/rand"
	"fmt"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

// Sign builds the RICAL and signs it, returning untagged COSE_Sign1 bytes.
func (b *RICALBuilder) Sign(signer crypto.Signer, chain [][]byte) ([]byte, error) {
	r, err := b.Build()
	if err != nil {
		return nil, err
	}
	return SignRICAL(r, signer, chain)
}

// SignRICAL encodes r as CBOR and signs it, returning untagged COSE_Sign1 bytes with chain in the
// PROTECTED x5chain header (DIS 18013-5 Annex F). chain is leaf-first; the root shall not be
// included. The COSE algorithm is chosen from signer's key type.
func SignRICAL(r *RICAL, signer crypto.Signer, chain [][]byte) ([]byte, error) {
	alg, err := algForKey(signer.Public())
	if err != nil {
		return nil, err
	}
	payload, err := r.MarshalCBOR()
	if err != nil {
		return nil, err
	}
	protected, err := cose.EncodeProtected(alg.ID, chain, true)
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
		return nil, fmt.Errorf("vical: signing RICAL: %w", err)
	}
	return cose.Encode(protected, chain, true, payload, signature)
}
