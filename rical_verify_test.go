package vical_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestVerifyRICALRoundTrip(t *testing.T) {
	signerDER, signerKey := testca.SelfNoEKU(t)
	rootPool := x509.NewCertPool()
	sc, err := x509.ParseCertificate(signerDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool.AddCert(sc)
	readerDER, _ := testca.Self(t)
	sign1, err := vical.NewRICALBuilder("Reader Provider", "org.iso.18013.5.1.reader_authentication").
		SetID(1).
		AddCertificate(readerDER, true, vical.RICALName("Reader CA")).
		Sign(signerKey, [][]byte{signerDER})
	if err != nil {
		t.Fatal(err)
	}
	r, signer, err := vical.VerifyRICAL(sign1, rootPool)
	if err != nil {
		t.Fatalf("VerifyRICAL failed: %v", err)
	}
	if r.Provider != "Reader Provider" || len(r.CertificateInfos) != 1 {
		t.Fatalf("bad RICAL: %+v", r)
	}
	if len(r.TrustAnchors()) != 1 {
		t.Fatalf("expected 1 trust anchor, got %d", len(r.TrustAnchors()))
	}
	if signer.Certificate == nil {
		t.Fatal("expected verified signer certificate")
	}
}

func TestVerifyRICALBuildsChainToRoot(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber:          rootSerial,
		Subject:               pkix.Name{CommonName: "go-vical Test Root CA"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{CommonName: "go-vical Test RICAL Signer"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{0x05, 0x06, 0x07, 0x08},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, rootTmpl, leafKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}

	readerDER, _ := testca.Self(t)
	sign1, err := vical.NewRICALBuilder("Reader Provider", "org.iso.18013.5.1.reader_authentication").
		AddCertificate(readerDER, true).
		Sign(leafKey, [][]byte{leafDER})
	if err != nil {
		t.Fatal(err)
	}

	rootPool := x509.NewCertPool()
	rootPool.AddCert(rootCert)

	r, signer, err := vical.VerifyRICAL(sign1, rootPool)
	if err != nil {
		t.Fatalf("VerifyRICAL failed: %v", err)
	}
	if r == nil {
		t.Fatal("expected non-nil RICAL")
	}
	if len(signer.Chain) != 2 {
		t.Fatalf("expected chain length 2, got %d: %+v", len(signer.Chain), signer.Chain)
	}
}

func TestVerifyRICALRejectsTamperedPayload(t *testing.T) {
	signerDER, signerKey := testca.SelfNoEKU(t)
	rootPool := x509.NewCertPool()
	sc, err := x509.ParseCertificate(signerDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool.AddCert(sc)
	readerDER, _ := testca.Self(t)
	sign1, err := vical.NewRICALBuilder("P", "org.iso.18013.5.1.reader_authentication").
		AddCertificate(readerDER, true).Sign(signerKey, [][]byte{signerDER})
	if err != nil {
		t.Fatal(err)
	}
	sign1[len(sign1)-1] ^= 0xFF
	_, _, err = vical.VerifyRICAL(sign1, rootPool)
	if err == nil || !errors.Is(err, vical.ErrSignature) {
		t.Fatalf("expected ErrSignature on a tampered envelope, got: %v", err)
	}
}
