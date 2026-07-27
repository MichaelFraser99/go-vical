package vical

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// Builder incrementally assembles a VICAL, deferring any errors until Build
// is called.
type Builder struct {
	v    VICAL
	errs []error
}

// NewBuilder returns a Builder for a VICAL published by provider.
func NewBuilder(provider string) *Builder {
	return &Builder{v: VICAL{Version: "1.0", VICALProvider: provider}}
}

// SetDate sets the VICAL's date field.
func (b *Builder) SetDate(t time.Time) *Builder { b.v.Date = t.UTC(); return b }

// SetNextUpdate sets the VICAL's nextUpdate field.
func (b *Builder) SetNextUpdate(t time.Time) *Builder { u := t.UTC(); b.v.NextUpdate = &u; return b }

// SetNotAfter sets the VICAL's notAfter field (the hard expiry, DIS 18013-5 §C.1.7.1).
func (b *Builder) SetNotAfter(t time.Time) *Builder { u := t.UTC(); b.v.NotAfter = &u; return b }

// SetIssueID sets the VICAL's vicalIssueID field.
func (b *Builder) SetIssueID(id uint64) *Builder { b.v.VICALIssueID = &id; return b }

// SetVicalURL sets the VICAL's vicalURL field (the retrieval endpoint, DIS §C.1.7.3).
func (b *Builder) SetVicalURL(url string) *Builder { b.v.VicalURL = url; return b }

// CertOption customizes a CertificateInfo added via Builder.AddCertificate.
type CertOption func(*CertificateInfo)

// IssuingCountry sets the CertificateInfo's issuingCountry field.
func IssuingCountry(c string) CertOption { return func(ci *CertificateInfo) { ci.IssuingCountry = c } }

// IssuingAuthority sets the CertificateInfo's issuingAuthority field.
func IssuingAuthority(a string) CertOption {
	return func(ci *CertificateInfo) { ci.IssuingAuthority = a }
}

// StateOrProvinceName sets the CertificateInfo's stateOrProvinceName field.
func StateOrProvinceName(s string) CertOption {
	return func(ci *CertificateInfo) { ci.StateOrProvinceName = s }
}

// CertificateProfile sets the CertificateInfo's certificateProfile field.
func CertificateProfile(p ...string) CertOption {
	return func(ci *CertificateInfo) { ci.CertificateProfile = p }
}

// AddCertificate parses der and appends a CertificateInfo derived from it,
// tagged with docType and customized by opts. Parse errors and a missing
// docType are deferred until Build.
func (b *Builder) AddCertificate(der []byte, docType []string, opts ...CertOption) *Builder {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.errs = append(b.errs, fmt.Errorf("vical: parsing certificate: %w", err))
		return b
	}
	if len(docType) == 0 {
		b.errs = append(b.errs, errors.New("vical: docType is required"))
		return b
	}
	nb, na := cert.NotBefore.UTC(), cert.NotAfter.UTC()
	ci := CertificateInfo{
		Certificate:  append([]byte(nil), der...),
		SerialNumber: cert.SerialNumber,
		SKI:          append([]byte(nil), cert.SubjectKeyId...),
		DocType:      append([]string(nil), docType...),
		Issuer:       append([]byte(nil), cert.RawIssuer...),
		Subject:      append([]byte(nil), cert.RawSubject...),
		NotBefore:    &nb,
		NotAfter:     &na,
	}
	for _, o := range opts {
		o(&ci)
	}
	b.v.CertificateInfos = append(b.v.CertificateInfos, ci)
	return b
}

// Build finalizes the VICAL, surfacing any deferred errors from
// AddCertificate calls.
func (b *Builder) Build() (*VICAL, error) {
	if err := errors.Join(b.errs...); err != nil {
		return nil, err
	}
	if b.v.Date.IsZero() {
		b.v.Date = time.Now().UTC()
	}
	if len(b.v.CertificateInfos) == 0 {
		return nil, errors.New("vical: at least one certificate is required")
	}
	return &b.v, nil
}
