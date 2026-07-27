package vical_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)

	v, signer, err := vical.Verify(sign1, roots)
	if err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
	if v.VICALProvider != "Prov" {
		t.Fatalf("VICALProvider = %q, want %q", v.VICALProvider, "Prov")
	}
	if signer.Certificate == nil || signer.Certificate.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Fatalf("signer.Certificate = %v, want serial %v", signer.Certificate, cert.SerialNumber)
	}

	tampered := append([]byte(nil), sign1...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, err := vical.Verify(tampered, roots); !errors.Is(err, vical.ErrSignature) {
		t.Fatalf("Verify(tampered) = %v, want ErrSignature", err)
	}
}

func TestSignVerifyAllAlgorithms(t *testing.T) {
	cases := []struct {
		name string
		gen  func(t *testing.T) crypto.Signer
	}{
		{"P-256", func(t *testing.T) crypto.Signer {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			return key
		}},
		{"P-384", func(t *testing.T) crypto.Signer {
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			return key
		}},
		{"P-521", func(t *testing.T) crypto.Signer {
			key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			return key
		}},
		{"Ed25519", func(t *testing.T) crypto.Signer {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("ed25519.GenerateKey: %v", err)
			}
			return priv
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.gen(t)
			der := testca.SelfSigner(t, key)

			sign1, err := vical.NewBuilder("Prov").
				AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
				Sign(key, [][]byte{der})
			if err != nil {
				t.Fatal(err)
			}

			roots := x509.NewCertPool()
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots.AddCert(cert)

			v, signer, err := vical.Verify(sign1, roots)
			if err != nil {
				t.Fatalf("Verify() = %v, want nil", err)
			}
			if v.VICALProvider != "Prov" {
				t.Fatalf("VICALProvider = %q, want %q", v.VICALProvider, "Prov")
			}
			if signer.Certificate == nil || signer.Certificate.SerialNumber.Cmp(cert.SerialNumber) != 0 {
				t.Fatalf("signer.Certificate = %v, want serial %v", signer.Certificate, cert.SerialNumber)
			}
		})
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	if _, _, err := vical.Verify([]byte{0x00}, nil); !errors.Is(err, vical.ErrMalformed) {
		t.Fatalf("Verify(0x00) = %v, want ErrMalformed", err)
	}
	if _, _, err := vical.Verify([]byte{0xff, 0x00, 0x01}, nil); !errors.Is(err, vical.ErrMalformed) {
		t.Fatalf("Verify(garbage) = %v, want ErrMalformed", err)
	}
}

func TestVerifyRejectsExpiredVICAL(t *testing.T) {
	der, key := testca.Self(t)
	past := time.Now().Add(-24 * time.Hour)
	sign1, err := vical.NewBuilder("Prov").
		SetNotAfter(past).
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	roots.AddCert(cert)
	if _, _, err := vical.Verify(sign1, roots); err == nil {
		t.Fatal("expected Verify to reject a VICAL past its notAfter")
	}
}
