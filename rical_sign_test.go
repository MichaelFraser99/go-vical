package vical_test

import (
	"testing"

	cbor "github.com/MichaelFraser99/go-cbor"
	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/cose"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestSignRICALPutsX5ChainInProtected(t *testing.T) {
	der, key := testca.SelfNoEKU(t)
	sign1, err := vical.NewRICALBuilder("P", "org.iso.18013.5.1.reader_authentication").
		AddCertificate(der, true).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	m, err := cose.Decode(sign1)
	if err != nil {
		t.Fatal(err)
	}
	var ph map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(m.Protected, &ph); err != nil {
		t.Fatal(err)
	}
	if _, ok := ph[33]; !ok {
		t.Fatal("RICAL x5chain must be in the protected header")
	}
}
