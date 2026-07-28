package vical_test

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/MichaelFraser99/go-vical"
)

func nestedBomb(depthUnit, siblings int) []byte {
	b := []byte{0x9a, byte(siblings >> 24), byte(siblings >> 16), byte(siblings >> 8), byte(siblings)}
	for i := 0; i < siblings; i++ {
		b = append(b, bytes.Repeat([]byte{0x81}, depthUnit)...)
		b = append(b, 0x00)
	}
	return b
}

func TestVerifyBoundsHostileInput(t *testing.T) {
	data := nestedBomb(500, 20000)
	roots := x509.NewCertPool()
	start := time.Now()
	_, _, err := vical.Verify(data, roots)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error on hostile input")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Verify took %v on hostile %d-byte input: decoder is not bounding nesting", elapsed, len(data))
	}
}

func TestDecodeBoundsHostileInput(t *testing.T) {
	data := nestedBomb(500, 20000)
	start := time.Now()
	_, err := vical.Decode(data)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error on hostile input")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("Decode took %v on hostile %d-byte input: decoder is not bounding nesting", elapsed, len(data))
	}
}
