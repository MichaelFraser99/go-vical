package cose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"
)

func TestECDSARoundTripRaw(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	digest := sha256.Sum256([]byte("hello"))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ECDSASigToRaw(der, 32)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 64 {
		t.Fatalf("raw len = %d, want 64", len(raw))
	}
	r, s, err := ECDSARawToSig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("verify failed after raw round-trip")
	}
}

func marshalECDSASig(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	der, err := asn1.Marshal(ecdsaSig{R: r, S: s})
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}
	return der
}

func TestECDSARawToSigInvalid(t *testing.T) {
	if _, _, err := ECDSARawToSig([]byte{0x01}); err == nil {
		t.Error("odd-length raw signature: want error")
	}
	if _, _, err := ECDSARawToSig(nil); err == nil {
		t.Error("empty raw signature: want error")
	}
}

func TestECDSASigToRawNegativeComponent(t *testing.T) {
	negR := big.NewInt(-1)
	posS := big.NewInt(1)
	der := marshalECDSASig(t, negR, posS)

	if _, err := ECDSASigToRaw(der, 32); err == nil {
		t.Fatal("ECDSASigToRaw with negative R = nil error, want non-nil")
	}

	der = marshalECDSASig(t, posS, negR)
	if _, err := ECDSASigToRaw(der, 32); err == nil {
		t.Fatal("ECDSASigToRaw with negative S = nil error, want non-nil")
	}
}

func TestECDSASigToRawComponentTooWide(t *testing.T) {
	wide := make([]byte, 33)
	wide[0] = 0x01
	r := new(big.Int).SetBytes(wide)
	s := big.NewInt(1)
	der := marshalECDSASig(t, r, s)

	if _, err := ECDSASigToRaw(der, 32); err == nil {
		t.Fatal("ECDSASigToRaw with 33-byte R and coordLen 32 = nil error, want non-nil")
	}

	der = marshalECDSASig(t, s, r)
	if _, err := ECDSASigToRaw(der, 32); err == nil {
		t.Fatal("ECDSASigToRaw with 33-byte S and coordLen 32 = nil error, want non-nil")
	}
}

func TestECDSASigToRawComponentExactWidthBoundary(t *testing.T) {
	coordLen := 32
	full := make([]byte, coordLen)
	for i := range full {
		full[i] = 0xFF
	}
	r := new(big.Int).SetBytes(full)
	s := big.NewInt(42)
	der := marshalECDSASig(t, r, s)

	raw, err := ECDSASigToRaw(der, coordLen)
	if err != nil {
		t.Fatalf("ECDSASigToRaw with R exactly coordLen*8 bits = %v, want nil error", err)
	}
	if len(raw) != 2*coordLen {
		t.Fatalf("raw length = %d, want %d", len(raw), 2*coordLen)
	}
	if r.BitLen() != coordLen*8 {
		t.Fatalf("test setup invalid: R.BitLen() = %d, want %d", r.BitLen(), coordLen*8)
	}
}
