package vical_test

import (
	"crypto/x509"
	"testing"

	"github.com/MichaelFraser99/go-vical"
)

func testVICAL() *vical.VICAL {
	return &vical.VICAL{
		CertificateInfos: []vical.CertificateInfo{
			{
				SKI:     []byte{0x01, 0x02, 0x03},
				DocType: []string{"org.iso.18013.5.1.mDL"},
			},
			{
				SKI:     []byte{0xAA, 0xBB, 0xCC},
				DocType: []string{"org.iso.23220.2.photoID"},
			},
		},
	}
}

func TestFindBySKI(t *testing.T) {
	v := testVICAL()

	found := v.FindBySKI([]byte{0x01, 0x02, 0x03})
	if len(found) != 1 {
		t.Fatalf("FindBySKI() returned %d entries, want 1", len(found))
	}
	if string(found[0].SKI) != string(v.CertificateInfos[0].SKI) {
		t.Fatalf("FindBySKI() returned the wrong entry: %x", found[0].SKI)
	}

	notFound := v.FindBySKI([]byte{0xDE, 0xAD, 0xBE, 0xEF})
	if len(notFound) != 0 {
		t.Fatalf("FindBySKI() returned %d entries, want 0", len(notFound))
	}
}

func TestFindByDocType(t *testing.T) {
	v := testVICAL()

	found := v.FindByDocType("org.iso.23220.2.photoID")
	if len(found) != 1 {
		t.Fatalf("FindByDocType() returned %d entries, want 1", len(found))
	}
	if string(found[0].SKI) != string(v.CertificateInfos[1].SKI) {
		t.Fatalf("FindByDocType() returned the wrong entry: %x", found[0].SKI)
	}

	notFound := v.FindByDocType("org.iso.99999.9.unknown")
	if len(notFound) != 0 {
		t.Fatalf("FindByDocType() returned %d entries, want 0", len(notFound))
	}
}

func TestIsTrusted(t *testing.T) {
	v := testVICAL()

	trusted := &x509.Certificate{SubjectKeyId: []byte{0x01, 0x02, 0x03}}
	if !v.IsTrusted(trusted, "org.iso.18013.5.1.mDL") {
		t.Fatal("IsTrusted() = false, want true when SKI and docType both match")
	}

	skiMismatch := &x509.Certificate{SubjectKeyId: []byte{0xDE, 0xAD, 0xBE, 0xEF}}
	if v.IsTrusted(skiMismatch, "org.iso.18013.5.1.mDL") {
		t.Fatal("IsTrusted() = true, want false when SKI does not match")
	}

	docTypeMismatch := &x509.Certificate{SubjectKeyId: []byte{0x01, 0x02, 0x03}}
	if v.IsTrusted(docTypeMismatch, "org.iso.23220.2.photoID") {
		t.Fatal("IsTrusted() = true, want false when docType does not match SKI's entry")
	}
}

func TestIsTrustedRejectsEmptySKI(t *testing.T) {
	v := &vical.VICAL{
		CertificateInfos: []vical.CertificateInfo{
			{SKI: nil, DocType: []string{"org.iso.18013.5.1.mDL"}},
		},
	}
	certNoSKI := &x509.Certificate{}
	if v.IsTrusted(certNoSKI, "org.iso.18013.5.1.mDL") {
		t.Fatal("IsTrusted matched on empty SKI, want false")
	}
	if got := v.FindBySKI(nil); len(got) != 0 {
		t.Fatalf("FindBySKI(nil) = %d entries, want 0", len(got))
	}
}
