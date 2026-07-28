package vical_test

import (
	"crypto/x509"
	"fmt"
	"testing"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func benchLookupVICAL(n int) (*vical.VICAL, *x509.Certificate) {
	infos := make([]vical.CertificateInfo, n)
	for i := range infos {
		infos[i] = vical.CertificateInfo{
			SKI:     []byte{byte(i), byte(i >> 8), byte(i >> 16), 0xAB},
			DocType: []string{"org.iso.18013.5.1.mDL"},
		}
	}
	last := n - 1
	cert := &x509.Certificate{SubjectKeyId: []byte{byte(last), byte(last >> 8), byte(last >> 16), 0xAB}}
	return &vical.VICAL{CertificateInfos: infos}, cert
}

func benchIACADERs(tb testing.TB, n int) [][]byte {
	ders := make([][]byte, n)
	for i := range ders {
		ders[i], _ = testca.Self(tb)
	}
	return ders
}

func BenchmarkIsTrusted(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		v, cert := benchLookupVICAL(n)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !v.IsTrusted(cert, "org.iso.18013.5.1.mDL") {
					b.Fatal("not trusted")
				}
			}
		})
	}
}

func BenchmarkFindBySKI(b *testing.B) {
	for _, n := range []int{100, 1000} {
		v, cert := benchLookupVICAL(n)
		ski := cert.SubjectKeyId
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = v.FindBySKI(ski)
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	for _, n := range []int{10, 100} {
		signerDER, signerKey := testca.Self(b)
		ders := benchIACADERs(b, n)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				builder := vical.NewBuilder("bench")
				for _, der := range ders {
					builder.AddCertificate(der, []string{"org.iso.18013.5.1.mDL"})
				}
				if _, err := builder.Sign(signerKey, [][]byte{signerDER}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, n := range []int{10, 100} {
		signerDER, signerKey := testca.Self(b)
		builder := vical.NewBuilder("bench")
		for _, der := range benchIACADERs(b, n) {
			builder.AddCertificate(der, []string{"org.iso.18013.5.1.mDL"})
		}
		sign1, err := builder.Sign(signerKey, [][]byte{signerDER})
		if err != nil {
			b.Fatal(err)
		}
		roots := x509.NewCertPool()
		cert, _ := x509.ParseCertificate(signerDER)
		roots.AddCert(cert)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, err := vical.Verify(sign1, roots); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
