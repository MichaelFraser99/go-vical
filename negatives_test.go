package vical_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestSignRejectsUnsupportedKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := testca.Self(t)
	_, err = vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if !errors.Is(err, vical.ErrUnsupportedAlgorithm) {
		t.Fatalf("Sign with P-224 key = %v, want ErrUnsupportedAlgorithm", err)
	}
	if !strings.Contains(err.Error(), "P-224") {
		t.Errorf("error %q does not name the offending curve (P-224)", err)
	}
}
