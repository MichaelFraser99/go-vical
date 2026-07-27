package vical_test

import (
	"bytes"
	"math/big"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
	"github.com/MichaelFraser99/go-vical/internal/testca"
)

func TestVICALRoundTrip(t *testing.T) {
	in := &vical.VICAL{
		Version:       "1.0",
		VICALProvider: "Test Provider",
		Date:          time.Date(2026, 7, 22, 0, 0, 0, 0, time.UTC),
		CertificateInfos: []vical.CertificateInfo{{
			Certificate:  []byte{0x30, 0x03, 0x01, 0x02, 0x03},
			SerialNumber: big.NewInt(1234567890),
			SKI:          []byte{0xaa, 0xbb},
			DocType:      []string{"org.iso.18013.5.1.mDL"},
		}},
	}
	b, err := in.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	out, err := vical.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Version != "1.0" || out.VICALProvider != "Test Provider" {
		t.Fatalf("scalars: %+v", out)
	}
	if len(out.CertificateInfos) != 1 || out.CertificateInfos[0].SerialNumber.Cmp(big.NewInt(1234567890)) != 0 {
		t.Fatalf("certinfo: %+v", out.CertificateInfos)
	}
	if !out.Date.Equal(in.Date) {
		t.Fatalf("date: %v != %v", out.Date, in.Date)
	}

	t.Run("date encodes as tag 0 tdate", func(t *testing.T) {
		want := []byte("2026-07-22T00:00:00Z")
		head := []byte{0xc0, 0x74}
		wantHead := append(append([]byte{}, head...), want...)
		if !bytes.Contains(b, wantHead) {
			t.Fatalf("expected tag-0 tdate %q (bytes % x) within encoded VICAL, got % x", want, wantHead, b)
		}
	})
}

func TestVICALExtensionsRoundTrip(t *testing.T) {
	in := &vical.VICAL{
		Version:       "1.0",
		VICALProvider: "Test Provider",
		Date:          time.Date(2026, 7, 22, 0, 0, 0, 0, time.UTC),
		CertificateInfos: []vical.CertificateInfo{{
			Certificate:  []byte{0x30, 0x03, 0x01, 0x02, 0x03},
			SerialNumber: big.NewInt(1234567890),
			SKI:          []byte{0xaa, 0xbb},
			DocType:      []string{"org.iso.18013.5.1.mDL"},
		}},
		Extensions: map[string]any{"x-foo": int64(1)},
	}
	b, err := in.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	out, err := vical.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := out.Extensions["x-foo"]
	if !ok {
		t.Fatalf("expected extensions to contain x-foo, got %+v", out.Extensions)
	}
	n, ok := v.(int64)
	if !ok || n != 1 {
		t.Fatalf("expected x-foo == int64(1), got %#v", v)
	}
}

func TestVICALMarshalCBORDeterministic(t *testing.T) {
	in := &vical.VICAL{
		Version:       "1.0",
		VICALProvider: "Test Provider",
		Date:          time.Date(2026, 7, 22, 0, 0, 0, 0, time.UTC),
		CertificateInfos: []vical.CertificateInfo{{
			Certificate:  []byte{0x30, 0x03, 0x01, 0x02, 0x03},
			SerialNumber: big.NewInt(1234567890),
			SKI:          []byte{0xaa, 0xbb},
			DocType:      []string{"org.iso.18013.5.1.mDL"},
		}},
	}
	b1, err := in.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	b2, err := in.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("expected identical bytes across marshal calls:\n%x\n%x", b1, b2)
	}
}

func TestVICALDISFieldsRoundTrip(t *testing.T) {
	na := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	der, _ := testca.Self(t)
	v, err := vical.NewBuilder("Prov").
		SetNotAfter(na).
		SetVicalURL("https://example/vical").
		AddCertificate(der, []string{"org.iso.18013.5.1.mDL"}).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	got, err := vical.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.NotAfter == nil || !got.NotAfter.Equal(na) {
		t.Fatalf("notAfter round-trip failed: %v", got.NotAfter)
	}
	if got.VicalURL != "https://example/vical" {
		t.Fatalf("vicalURL round-trip failed: %q", got.VicalURL)
	}
}
