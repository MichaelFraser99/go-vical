package vical_test

import (
	"crypto/x509"
	"errors"
	"testing"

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
