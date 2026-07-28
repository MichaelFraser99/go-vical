package vical_test

import (
	"testing"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestSignProducesCOSESign1(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	if len(sign1) == 0 || sign1[0]>>5 != 4 {
		t.Fatalf("expected a CBOR array (COSE_Sign1), got 0x%02x", sign1[0])
	}
}
