package vical_test

import (
	"testing"

	vical "github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestRICALBuilder(t *testing.T) {
	der, _ := testca.Self(t)
	r, err := vical.NewRICALBuilder("Reader Provider", "org.iso.18013.5.1.reader_authentication").
		SetID(1).
		AddCertificate(der, true, vical.RICALName("Example Reader CA"), vical.RICALIssuingCountry("GB")).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if r.Type == "" || len(r.CertificateInfos) != 1 || !r.CertificateInfos[0].IsTrustAnchor {
		t.Fatalf("builder produced bad RICAL: %+v", r)
	}
	if r.CertificateInfos[0].Name != "Example Reader CA" {
		t.Fatalf("name not set: %q", r.CertificateInfos[0].Name)
	}
}

func TestRICALBuilderRequiresType(t *testing.T) {
	der, _ := testca.Self(t)
	if _, err := vical.NewRICALBuilder("P", "").AddCertificate(der, true).Build(); err == nil {
		t.Fatal("expected error when RICAL type is empty")
	}
}
