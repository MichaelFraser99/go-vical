package vical_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/MichaelFraser99/go-vical"
)

func mdlVICALCert(cn string, key *ecdsa.PrivateKey) []byte {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
		IsCA:                  true,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 0, 18013, 5, 1, 8}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return der
}

func Example() {
	signerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signerDER := mdlVICALCert("Example VICAL Signer", signerKey)

	iacaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iacaDER := mdlVICALCert("Example IACA", iacaKey)

	sign1, err := vical.NewBuilder("Example VICAL Provider").
		SetIssueID(1).
		AddCertificate(iacaDER, []string{"org.iso.18013.5.1.mDL"}, vical.IssuingCountry("GB")).
		Sign(signerKey, [][]byte{signerDER})
	if err != nil {
		fmt.Println("sign:", err)
		return
	}

	roots := x509.NewCertPool()
	signerCert, _ := x509.ParseCertificate(signerDER)
	roots.AddCert(signerCert)

	v, _, err := vical.Verify(sign1, roots)
	if err != nil {
		fmt.Println("verify:", err)
		return
	}
	fmt.Printf("%s has %d certificate(s)\n", v.VICALProvider, len(v.CertificateInfos))
}
