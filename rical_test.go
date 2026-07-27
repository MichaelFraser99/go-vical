package vical_test

import (
	"math/big"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestRICALRoundTrip(t *testing.T) {
	der, _ := testca.Self(t)
	r := &vical.RICAL{
		Version:  "1.0",
		Provider: "Reader Trust Provider",
		Date:     time.Now().UTC().Truncate(time.Second),
		Type:     "org.iso.18013.5.1.reader_authentication",
		CertificateInfos: []vical.RICALCertificateInfo{{
			Certificate:   der,
			SerialNumber:  big.NewInt(42),
			SKI:           []byte{0x01, 0x02},
			IsTrustAnchor: true,
		}},
	}
	b, err := r.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	got, err := vical.DecodeRICAL(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != r.Provider || got.Type != r.Type || len(got.CertificateInfos) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if !got.CertificateInfos[0].IsTrustAnchor {
		t.Fatal("isTrustAnchor did not round-trip")
	}
}
