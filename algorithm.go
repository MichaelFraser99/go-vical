package vical

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"fmt"
	"maps"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

// ErrUnsupportedAlgorithm indicates that a key or COSE algorithm identifier
// is not one of the algorithms go-vical supports.
var ErrUnsupportedAlgorithm = errors.New("vical: unsupported algorithm")

// Algorithm describes a COSE signature algorithm supported by go-vical.
type Algorithm struct {
	ID       int64
	hash     crypto.Hash
	coordLen int
	verify   func(pub crypto.PublicKey, message, sig []byte) error
}

// NewAlgorithm builds an Algorithm for registration with WithAlgorithm, letting callers add
// COSE verification algorithms beyond the built-in set (for example brainpool or Ed448
// curves). verify checks a COSE signature against a public key over the Sig_structure message
// bytes. Note that stdlib crypto/x509 cannot chain-build certificates on non-standard curves,
// so such algorithms may still require caller-side path validation of the signer certificate.
func NewAlgorithm(id int64, verify func(pub crypto.PublicKey, message, sig []byte) error) Algorithm {
	return Algorithm{ID: id, verify: verify}
}

var builtinAlgorithms = map[int64]Algorithm{
	-7:  ecdsaAlg(-7, crypto.SHA256, 32),
	-35: ecdsaAlg(-35, crypto.SHA384, 48),
	-36: ecdsaAlg(-36, crypto.SHA512, 66),
	-8:  eddsaAlg(),
}

func defaultAlgorithms() map[int64]Algorithm {
	return maps.Clone(builtinAlgorithms)
}

func ecdsaAlg(id int64, h crypto.Hash, coordLen int) Algorithm {
	return Algorithm{ID: id, hash: h, coordLen: coordLen, verify: func(pub crypto.PublicKey, message, sig []byte) error {
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return ErrUnsupportedAlgorithm
		}
		if len(sig) != 2*coordLen {
			return fmt.Errorf("vical: ECDSA signature length %d, want %d", len(sig), 2*coordLen)
		}
		digest := h.New()
		digest.Write(message)
		r, s, err := cose.ECDSARawToSig(sig)
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pk, digest.Sum(nil), r, s) {
			return errors.New("vical: ECDSA signature invalid")
		}
		return nil
	}}
}

func eddsaAlg() Algorithm {
	return Algorithm{ID: -8, hash: 0, verify: func(pub crypto.PublicKey, message, sig []byte) error {
		pk, ok := pub.(ed25519.PublicKey)
		if !ok {
			return ErrUnsupportedAlgorithm
		}
		if !ed25519.Verify(pk, message, sig) {
			return errors.New("vical: Ed25519 signature invalid")
		}
		return nil
	}}
}

func algForKey(pub crypto.PublicKey) (Algorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return builtinAlgorithms[-7], nil
		case elliptic.P384():
			return builtinAlgorithms[-35], nil
		case elliptic.P521():
			return builtinAlgorithms[-36], nil
		}
		curve := "unknown"
		if k.Curve != nil {
			curve = k.Curve.Params().Name
		}
		return Algorithm{}, fmt.Errorf("%w: unsupported ECDSA curve %q", ErrUnsupportedAlgorithm, curve)
	case ed25519.PublicKey:
		return builtinAlgorithms[-8], nil
	}
	return Algorithm{}, fmt.Errorf("%w: key type %T", ErrUnsupportedAlgorithm, pub)
}
