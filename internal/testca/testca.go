package testca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func template(t testing.TB) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("testca: generating serial: %v", err)
	}

	now := time.Now()
	return &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "go-vical Test CA",
			Organization: []string{"go-vical"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
		IsCA:                  true,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 8}},
	}
}

func SelfSigner(t testing.TB, key crypto.Signer) []byte {
	t.Helper()

	tmpl := template(t)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("testca: creating certificate: %v", err)
	}
	return der
}

func Self(t testing.TB) (der []byte, key *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("testca: generating key: %v", err)
	}

	return SelfSigner(t, key), key
}

func SelfNoEKU(t testing.TB) (der []byte, key *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("testca: generating key: %v", err)
	}

	tmpl := template(t)
	tmpl.UnknownExtKeyUsage = nil
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("testca: creating certificate: %v", err)
	}
	return der, key
}
