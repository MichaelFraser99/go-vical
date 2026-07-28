package vical

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	cbor "github.com/MichaelFraser99/go-cbor"
	"github.com/MichaelFraser99/go-vical/internal/cose"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestVerifyWithRegisteredAlgorithm(t *testing.T) {
	der, key := testca.Self(t)
	v, err := NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := v.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	protected, err := cbor.Marshal(map[int64]any{1: int64(-100)})
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := cose.SigStructure(protected, payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	derSig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	rawSig, err := cose.ECDSASigToRaw(derSig, 32)
	if err != nil {
		t.Fatal(err)
	}
	sign1, err := cose.Encode(protected, cose.Headers{X5Chain: [][]byte{der}}, payload, rawSig)
	if err != nil {
		t.Fatal(err)
	}

	custom := NewAlgorithm(-100, func(pub crypto.PublicKey, message, sig []byte) error {
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("not ecdsa")
		}
		d := sha256.Sum256(message)
		r, s, err := cose.ECDSARawToSig(sig)
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pk, d[:], r, s) {
			return errors.New("bad signature")
		}
		return nil
	})

	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)

	out, _, err := Verify(sign1, roots, WithAlgorithm(custom))
	if err != nil {
		t.Fatalf("Verify with registered algorithm: %v", err)
	}
	if out.VICALProvider != "Prov" {
		t.Fatalf("provider = %q", out.VICALProvider)
	}

	if _, _, err := Verify(sign1, roots); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("without WithAlgorithm: err = %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestVerifyNilAlgorithmVerifyDoesNotPanic(t *testing.T) {
	der, key := testca.Self(t)
	v, err := NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := v.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	protected, err := cbor.Marshal(map[int64]any{1: int64(-100)})
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := cose.SigStructure(protected, payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	derSig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	rawSig, err := cose.ECDSASigToRaw(derSig, 32)
	if err != nil {
		t.Fatal(err)
	}
	sign1, err := cose.Encode(protected, cose.Headers{X5Chain: [][]byte{der}}, payload, rawSig)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	if _, _, err := Verify(sign1, roots, WithAlgorithm(NewAlgorithm(-100, nil))); err == nil {
		t.Fatal("Verify with a nil-verify algorithm: want error, got nil")
	}
}

func TestWithAlgorithmDoesNotOverrideBuiltin(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	brokenES256 := NewAlgorithm(-7, func(pub crypto.PublicKey, message, sig []byte) error {
		return errors.New("this must never run")
	})
	if _, _, err := Verify(sign1, roots, WithAlgorithm(brokenES256)); err != nil {
		t.Fatalf("built-in ES256 was overridden by WithAlgorithm: %v", err)
	}
}

func TestVerifyRejectsUnsupportedAlgorithm(t *testing.T) {
	der, key := testca.Self(t)
	v, err := NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := v.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	sign1, err := Sign(v, key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Decode(sign1)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := cose.EncodeProtected(-9)
	if err != nil {
		t.Fatal(err)
	}
	bogus, err := cose.Encode(protected, cose.Headers{Alg: -9, X5Chain: msg.X5Chain}, payload, msg.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(bogus, nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Verify() = %v, want ErrUnsupportedAlgorithm", err)
	}
}

func TestVerifyAuthenticatesProtectedHeader(t *testing.T) {
	der, key := testca.Self(t)
	sign1, err := NewBuilder("Prov").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Sign(key, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Decode(sign1)
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := cbor.Marshal(map[int64]any{1: int64(-7), 99: int64(0)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := cose.Encode(tampered, cose.Headers{X5Chain: msg.X5Chain}, msg.Payload, msg.Signature)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	if _, _, err := Verify(envelope, roots); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify accepted a mutated protected header: %v", err)
	}
}
