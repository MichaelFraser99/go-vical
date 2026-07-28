package cose

import (
	"errors"
	"fmt"

	cbor "github.com/MichaelFraser99/go-cbor"
)

const (
	labelAlg     = 1
	labelX5Chain = 33
)

var enc = mustEnc()

func mustEnc() cbor.Encoding {
	e, err := cbor.EncoderOptions{}.Encoding()
	if err != nil {
		panic(err)
	}
	return e
}

var dec = mustDec()

func mustDec() cbor.Decoding {
	opts := cbor.UntrustedDecoderOptions()
	opts.MaxStringLength = 0
	d, err := opts.Decoding()
	if err != nil {
		panic(err)
	}
	return d
}

// Headers holds the COSE header parameters used by go-vical: the signature
// algorithm and the x5chain certificate chain.
type Headers struct {
	Alg     int64
	X5Chain [][]byte
}

// EncodeProtected returns the CBOR-encoded protected header bstr containing
// only the alg parameter: {1: alg}.
func EncodeProtected(alg int64) ([]byte, error) {
	return enc.Marshal(map[int64]any{labelAlg: alg})
}

// SigStructure returns the CBOR encoding of the COSE Sig_structure used as
// the signing/verification input: ["Signature1", protected, empty bstr, payload].
func SigStructure(protected, payload []byte) ([]byte, error) {
	return enc.Marshal([]any{"Signature1", protected, []byte{}, payload})
}

// Encode returns the untagged COSE_Sign1 encoding of the given protected
// header bytes, unprotected headers, payload and signature.
func Encode(protected []byte, h Headers, payload, signature []byte) ([]byte, error) {
	var x5 any
	switch len(h.X5Chain) {
	case 0:
		return nil, errors.New("cose: x5chain must contain at least one certificate")
	case 1:
		x5 = h.X5Chain[0]
	default:
		x5 = h.X5Chain
	}
	unprotected := map[int64]any{labelX5Chain: x5}
	return enc.Marshal([]any{protected, unprotected, payload, signature})
}

// Message is the decoded form of a COSE_Sign1 envelope.
type Message struct {
	Protected []byte
	Alg       int64
	X5Chain   [][]byte
	Payload   []byte
	Signature []byte
}

// Decode parses an untagged COSE_Sign1 envelope from data.
func Decode(data []byte) (*Message, error) {
	var raw []cbor.RawMessage
	if err := dec.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("cose: malformed COSE_Sign1: %w", err)
	}
	if len(raw) != 4 {
		return nil, fmt.Errorf("cose: COSE_Sign1 must have 4 elements, got %d", len(raw))
	}
	m := &Message{}
	if err := dec.Unmarshal(raw[0], &m.Protected); err != nil {
		return nil, fmt.Errorf("cose: protected header not a bstr: %w", err)
	}
	var ph map[int64]cbor.RawMessage
	if err := dec.Unmarshal(m.Protected, &ph); err != nil {
		return nil, fmt.Errorf("cose: protected header not a map: %w", err)
	}
	if err := dec.Unmarshal(ph[labelAlg], &m.Alg); err != nil {
		return nil, fmt.Errorf("cose: missing/invalid alg: %w", err)
	}
	var up map[int64]cbor.RawMessage
	if err := dec.Unmarshal(raw[1], &up); err != nil {
		return nil, fmt.Errorf("cose: unprotected header not a map: %w", err)
	}
	if x5, ok := up[labelX5Chain]; ok {
		chain, err := decodeX5Chain(x5)
		if err != nil {
			return nil, err
		}
		m.X5Chain = chain
	}
	if err := dec.Unmarshal(raw[2], &m.Payload); err != nil {
		return nil, fmt.Errorf("cose: payload not a bstr: %w", err)
	}
	if err := dec.Unmarshal(raw[3], &m.Signature); err != nil {
		return nil, fmt.Errorf("cose: signature not a bstr: %w", err)
	}
	return m, nil
}

func decodeX5Chain(raw cbor.RawMessage) ([][]byte, error) {
	var single []byte
	if err := dec.Unmarshal(raw, &single); err == nil {
		return [][]byte{single}, nil
	}
	var many [][]byte
	if err := dec.Unmarshal(raw, &many); err != nil {
		return nil, fmt.Errorf("cose: x5chain not a bstr or array of bstr: %w", err)
	}
	return many, nil
}
