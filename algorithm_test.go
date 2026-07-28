package vical

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/MichaelFraser99/go-vical/internal/cose"
)

func TestAlgForKey(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, err := algForKey(&p256.PublicKey)
	if err != nil || a.ID != -7 {
		t.Fatalf("P-256 -> %d, %v; want -7", a.ID, err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, err = algForKey(pub)
	if err != nil || a.ID != -8 {
		t.Fatalf("Ed25519 -> %d, %v; want -8", a.ID, err)
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := algForKey(&p224.PublicKey); err == nil {
		t.Fatal("P-224 should be unsupported")
	}
}

func TestDefaultAlgorithmsVerify(t *testing.T) {
	message := []byte("go-vical test message")
	algs := defaultAlgorithms()

	ecdsaCases := []struct {
		name  string
		id    int64
		curve elliptic.Curve
	}{
		{"ES256", -7, elliptic.P256()},
		{"ES384", -35, elliptic.P384()},
		{"ES512", -36, elliptic.P521()},
	}

	otherKeyForECDSA := func(t *testing.T) crypto.PublicKey {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		return pub
	}

	for _, tc := range ecdsaCases {
		t.Run(tc.name, func(t *testing.T) {
			alg, ok := algs[tc.id]
			if !ok {
				t.Fatalf("algorithm %d not found in defaultAlgorithms", tc.id)
			}

			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}

			digest := alg.hash.New()
			digest.Write(message)
			sum := digest.Sum(nil)

			der, err := ecdsa.SignASN1(rand.Reader, key, sum)
			if err != nil {
				t.Fatalf("ecdsa.SignASN1: %v", err)
			}

			raw, err := cose.ECDSASigToRaw(der, alg.coordLen)
			if err != nil {
				t.Fatalf("ECDSASigToRaw: %v", err)
			}
			if len(raw) != 2*alg.coordLen {
				t.Fatalf("raw signature length = %d, want %d", len(raw), 2*alg.coordLen)
			}

			if err := alg.verify(&key.PublicKey, message, raw); err != nil {
				t.Fatalf("verify() = %v, want nil", err)
			}

			tampered := append([]byte(nil), message...)
			tampered[0] ^= 0xFF
			if err := alg.verify(&key.PublicKey, tampered, raw); err == nil {
				t.Fatal("verify() with tampered message = nil, want error")
			}

			wrongKey := otherKeyForECDSA(t)
			if err := alg.verify(wrongKey, message, raw); !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Fatalf("verify() with wrong key type = %v, want ErrUnsupportedAlgorithm", err)
			}
		})
	}

	t.Run("EdDSA", func(t *testing.T) {
		alg, ok := algs[-8]
		if !ok {
			t.Fatal("algorithm -8 not found in defaultAlgorithms")
		}

		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}

		sig := ed25519.Sign(priv, message)
		if err := alg.verify(pub, message, sig); err != nil {
			t.Fatalf("verify() = %v, want nil", err)
		}

		tampered := append([]byte(nil), message...)
		tampered[0] ^= 0xFF
		if err := alg.verify(pub, tampered, sig); err == nil {
			t.Fatal("verify() with tampered message = nil, want error")
		}

		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		if err := alg.verify(&p256Key.PublicKey, message, sig); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("verify() with wrong key type = %v, want ErrUnsupportedAlgorithm", err)
		}
	})
}

func TestECDSAVerifyRejectsNonCanonicalWidth(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alg := builtinAlgorithms[-7]
	for _, n := range []int{0, 63, 65, 128} {
		if err := alg.verify(&key.PublicKey, []byte("message"), make([]byte, n)); err == nil {
			t.Errorf("ES256 verify accepted a %d-byte signature, want error (canonical width is 64)", n)
		}
	}
}
