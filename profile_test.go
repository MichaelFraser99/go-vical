package vical_test

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestMDLVICALExtKeyUsageOID(t *testing.T) {
	got := vical.MDLVICALExtKeyUsageOID()
	want := asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 8}
	if !got.Equal(want) {
		t.Fatalf("MDLVICALExtKeyUsageOID() = %v, want %v", got, want)
	}
	got[0] = 99
	if again := vical.MDLVICALExtKeyUsageOID(); !again.Equal(want) {
		t.Fatalf("MDLVICALExtKeyUsageOID() returns a shared mutable slice: got %v after mutation", again)
	}
}

func TestDecodeRejectsSignedInput(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	_, err = vical.Decode(sign1)
	if err == nil {
		t.Fatal("Decode(sign1) = nil error, want an error pointing to Verify")
	}
	if !strings.Contains(err.Error(), "Verify") {
		t.Fatalf("Decode(sign1) error = %q, want it to mention Verify", err)
	}
}

func TestVerifyRejectsMissingVICALEKU(t *testing.T) {
	der, key := testca.SelfNoEKU(t)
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

	if _, _, err := vical.Verify(sign1, roots); !errors.Is(err, vical.ErrProfile) {
		t.Fatalf("Verify() = %v, want ErrProfile", err)
	}
}

func TestVerifyAcceptsConformantProfile(t *testing.T) {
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

	if _, _, err := vical.Verify(sign1, roots); err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
}
