package vical_test

import (
	"crypto/x509"
	"testing"
	"time"

	vical "github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestAddCertificateDerives(t *testing.T) {
	der, _ := testca.Self(t)
	cert, _ := x509.ParseCertificate(der)

	v, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}, vical.IssuingCountry("GB")).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	ci := v.CertificateInfos[0]
	if ci.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("serial: %v != %v", ci.SerialNumber, cert.SerialNumber)
	}
	if len(ci.SKI) == 0 || len(ci.SKI) != len(cert.SubjectKeyId) {
		t.Errorf("ski not derived: %x", ci.SKI)
	}
	if ci.IssuingCountry != "GB" {
		t.Errorf("country: %q", ci.IssuingCountry)
	}
	if ci.NotBefore == nil || !ci.NotBefore.Equal(cert.NotBefore) {
		t.Errorf("notBefore not derived")
	}
}

func TestBuilderRoundTripAllOptionalFields(t *testing.T) {
	der, _ := testca.Self(t)

	nextUpdate := time.Now().Add(24 * time.Hour)

	v, err := vical.NewBuilder("Prov").
		SetIssueID(42).
		SetNextUpdate(nextUpdate).
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"},
			vical.IssuingAuthority("DVLA"),
			vical.IssuingCountry("GB"),
			vical.StateOrProvinceName("England"),
			vical.CertificateProfile("profile-a", "profile-b"),
		).
		Build()
	if err != nil {
		t.Fatal(err)
	}

	data, err := v.MarshalCBOR()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	decoded, err := vical.Decode(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	if decoded.VICALIssueID == nil || *decoded.VICALIssueID != 42 {
		t.Errorf("vicalIssueID not round-tripped: %v", decoded.VICALIssueID)
	}
	if decoded.NextUpdate == nil || !decoded.NextUpdate.Equal(nextUpdate.UTC()) {
		t.Errorf("nextUpdate not round-tripped: %v", decoded.NextUpdate)
	}
	if len(decoded.CertificateInfos) != 1 {
		t.Fatalf("expected 1 certificateInfo, got %d", len(decoded.CertificateInfos))
	}
	ci := decoded.CertificateInfos[0]
	if ci.IssuingAuthority != "DVLA" {
		t.Errorf("issuingAuthority not round-tripped: %q", ci.IssuingAuthority)
	}
	if ci.IssuingCountry != "GB" {
		t.Errorf("issuingCountry not round-tripped: %q", ci.IssuingCountry)
	}
	if ci.StateOrProvinceName != "England" {
		t.Errorf("stateOrProvinceName not round-tripped: %q", ci.StateOrProvinceName)
	}
	if len(ci.CertificateProfile) != 2 || ci.CertificateProfile[0] != "profile-a" || ci.CertificateProfile[1] != "profile-b" {
		t.Errorf("certificateProfile not round-tripped: %v", ci.CertificateProfile)
	}
}

func TestBuilderSetDate(t *testing.T) {
	der, _ := testca.Self(t)
	want := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	v, err := vical.NewBuilder("Prov").
		SetDate(want).
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if !v.Date.Equal(want) {
		t.Fatalf("Date = %v, want %v", v.Date, want)
	}
}

func TestBuilderErrors(t *testing.T) {
	if _, err := vical.NewBuilder("Prov").Build(); err == nil {
		t.Error("Build with no certificates: want error")
	}
	if _, err := vical.NewBuilder("Prov").
		AddCertificate([]byte{0x00, 0x01}, []string{"org.iso.18013.5.1.mDL"}).
		Build(); err == nil {
		t.Error("AddCertificate with malformed DER: want error at Build")
	}
	der, _ := testca.Self(t)
	if _, err := vical.NewBuilder("Prov").
		AddCertificate(der, nil).
		Build(); err == nil {
		t.Error("AddCertificate with empty docType: want error")
	}
}

func TestAddCertificateCopiesCallerInputs(t *testing.T) {
	der, _ := testca.Self(t)
	work := append([]byte(nil), der...)
	docType := []string{"org.iso.18013.5.1.mDL"}
	v, err := vical.NewBuilder("Prov").AddCertificate(work, docType).Build()
	if err != nil {
		t.Fatal(err)
	}
	ci := v.CertificateInfos[0]
	skiWant, issWant, subWant, dtWant := string(ci.SKI), string(ci.Issuer), string(ci.Subject), ci.DocType[0]
	for i := range work {
		work[i] = 0
	}
	docType[0] = "mutated"
	if string(ci.SKI) != skiWant || string(ci.Issuer) != issWant || string(ci.Subject) != subWant {
		t.Error("AddCertificate aliased the caller's DER buffer into SKI/Issuer/Subject")
	}
	if ci.DocType[0] != dtWant {
		t.Error("AddCertificate aliased the caller's docType slice")
	}
}
