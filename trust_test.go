package vical_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestVerifyRejectsUntrustedRoot(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}

	otherDER, _ := testca.Self(t)
	otherCert, err := x509.ParseCertificate(otherDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(otherCert)

	if _, _, err := vical.Verify(sign1, roots); !errors.Is(err, vical.ErrUntrusted) {
		t.Fatalf("Verify() = %v, want ErrUntrusted", err)
	}
}

func TestVerifyRejectsExpiredSigner(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	future := time.Now().AddDate(2, 0, 0)
	if _, _, err := vical.Verify(sign1, roots, vical.At(future)); !errors.Is(err, vical.ErrUntrusted) {
		t.Fatalf("Verify() = %v, want ErrUntrusted", err)
	}
}

func TestVerifyChainPopulated(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	_, signer, err := vical.Verify(sign1, roots)
	if err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
	if len(signer.Chain) == 0 {
		t.Fatal("signer.Chain is empty, want non-empty")
	}
	if signer.Chain[0].SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Fatalf("signer.Chain[0] serial = %v, want %v", signer.Chain[0].SerialNumber, cert.SerialNumber)
	}
}

func TestVerifyNilRoots(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vical.Verify(sign1, nil); !errors.Is(err, vical.ErrUntrusted) {
		t.Fatalf("nil roots: err = %v, want ErrUntrusted", err)
	}
}

func TestVerifyBadIntermediate(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der, {0x00, 0x01, 0x02}})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	if _, _, err := vical.Verify(sign1, roots); !errors.Is(err, vical.ErrUntrusted) {
		t.Fatalf("bad intermediate: err = %v, want ErrUntrusted", err)
	}
}
