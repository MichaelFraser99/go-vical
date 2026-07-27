package vical_test

import (
	"crypto/x509"
	"testing"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func validSigned(tb testing.TB) ([]byte, *x509.CertPool) {
	der, key := testca.Self(tb)
	sign1, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		tb.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	roots.AddCert(cert)
	return sign1, roots
}

func FuzzVerify(f *testing.F) {
	seed, roots := validSigned(f)
	f.Add(seed)
	f.Add([]byte{0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = vical.Verify(data, roots)
	})
}

func FuzzVICALDecode(f *testing.F) {
	der, _ := testca.Self(f)
	v, err := vical.NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		f.Fatal(err)
	}
	payload, err := v.MarshalCBOR()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(payload)
	f.Add([]byte{0xa0})
	f.Add([]byte{0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = vical.Decode(data)
	})
}

func FuzzVerifyRICAL(f *testing.F) {
	_, roots := validSigned(f) // reuse existing helper for an empty-ish roots pool
	f.Add([]byte{0x00})
	f.Add([]byte{0x84})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = vical.VerifyRICAL(data, roots)
	})
}

func FuzzRICALDecode(f *testing.F) {
	f.Add([]byte{0xa0})
	f.Add([]byte{0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = vical.DecodeRICAL(data)
	})
}
