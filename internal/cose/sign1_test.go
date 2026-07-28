package cose

import (
	"bytes"
	"testing"

	cbor "github.com/MichaelFraser99/go-cbor"
)

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeMalformed(t *testing.T) {
	goodProtected, err := EncodeProtected(-7)
	if err != nil {
		t.Fatal(err)
	}
	goodUnprotected := map[int64]any{33: []byte{0x01}}
	cases := map[string][]any{
		"protected not bstr":  {int64(5), goodUnprotected, []byte{0x00}, []byte{0x00}},
		"protected not map":   {[]byte{0x05}, goodUnprotected, []byte{0x00}, []byte{0x00}},
		"missing alg":         {mustMarshal(t, map[int64]any{2: int64(0)}), goodUnprotected, []byte{0x00}, []byte{0x00}},
		"unprotected not map": {goodProtected, int64(5), []byte{0x00}, []byte{0x00}},
		"x5chain wrong type":  {goodProtected, map[int64]any{33: int64(5)}, []byte{0x00}, []byte{0x00}},
		"payload not bstr":    {goodProtected, goodUnprotected, int64(5), []byte{0x00}},
		"signature not bstr":  {goodProtected, goodUnprotected, []byte{0x00}, int64(5)},
	}
	for name, arr := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(mustMarshal(t, arr)); err == nil {
				t.Fatalf("Decode(%s) = nil error, want error", name)
			}
		})
	}
}

func TestSigStructureShape(t *testing.T) {
	protected, err := EncodeProtected(-7)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := SigStructure(protected, []byte{0x01})
	if err != nil {
		t.Fatal(err)
	}
	if ss[0] != 0x84 {
		t.Fatalf("want array(4) header 0x84, got 0x%02x", ss[0])
	}
	if !bytes.Contains(ss, []byte("Signature1")) {
		t.Fatal("missing context string")
	}
}

func TestEncodeDecodeRoundTripSingleCert(t *testing.T) {
	protected, err := EncodeProtected(-7)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0x01, 0x02, 0x03}
	signature := []byte{0x0a, 0x0b, 0x0c}
	cert := []byte{0xde, 0xad, 0xbe, 0xef}

	data, err := Encode(protected, Headers{Alg: -7, X5Chain: [][]byte{cert}}, payload, signature)
	if err != nil {
		t.Fatal(err)
	}

	msg, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Alg != -7 {
		t.Fatalf("want Alg -7, got %d", msg.Alg)
	}
	if len(msg.X5Chain) != 1 || !bytes.Equal(msg.X5Chain[0], cert) {
		t.Fatalf("want X5Chain [%x], got %x", cert, msg.X5Chain)
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("want Payload %x, got %x", payload, msg.Payload)
	}
	if !bytes.Equal(msg.Signature, signature) {
		t.Fatalf("want Signature %x, got %x", signature, msg.Signature)
	}
}

func TestEncodeDecodeRoundTripMultiCert(t *testing.T) {
	protected, err := EncodeProtected(-7)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0x01, 0x02, 0x03}
	signature := []byte{0x0a, 0x0b, 0x0c}
	certs := [][]byte{{0x01, 0x02}, {0x03, 0x04}, {0x05, 0x06}}

	data, err := Encode(protected, Headers{Alg: -7, X5Chain: certs}, payload, signature)
	if err != nil {
		t.Fatal(err)
	}

	msg, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Alg != -7 {
		t.Fatalf("want Alg -7, got %d", msg.Alg)
	}
	if len(msg.X5Chain) != len(certs) {
		t.Fatalf("want %d certs, got %d", len(certs), len(msg.X5Chain))
	}
	for i, c := range certs {
		if !bytes.Equal(msg.X5Chain[i], c) {
			t.Fatalf("cert %d: want %x, got %x", i, c, msg.X5Chain[i])
		}
	}
	if !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("want Payload %x, got %x", payload, msg.Payload)
	}
	if !bytes.Equal(msg.Signature, signature) {
		t.Fatalf("want Signature %x, got %x", signature, msg.Signature)
	}
}

func TestEncodeNoX5Chain(t *testing.T) {
	protected, err := EncodeProtected(-7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(protected, Headers{Alg: -7}, []byte{0x01}, []byte{0x02}); err == nil {
		t.Fatal("want error for empty X5Chain, got nil")
	}
}

func TestDecodeWrongElementCount(t *testing.T) {
	data, err := enc.Marshal([]any{[]byte{0x01}, map[int64]any{}, []byte{0x02}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); err == nil {
		t.Fatal("want error for wrong element count, got nil")
	}
}
