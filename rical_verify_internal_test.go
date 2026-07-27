package vical

import (
	"crypto/x509"
	"testing"
)

func TestCheckRICALProfileNoEKURequired(t *testing.T) {
	cert := &x509.Certificate{KeyUsage: x509.KeyUsageContentCommitment}
	if err := checkRICALProfile(cert, 0); err != nil {
		t.Fatalf("contentCommitment-only cert should pass RICAL profile: %v", err)
	}
}

func TestCheckRICALProfileRequiresContentCommitment(t *testing.T) {
	cert := &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}
	if err := checkRICALProfile(cert, 0); err == nil {
		t.Fatal("cert without contentCommitment should fail RICAL profile")
	}
}
