package vical

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// RICALBuilder incrementally assembles a RICAL, deferring errors until Build.
type RICALBuilder struct {
	r    RICAL
	errs []error
}

// NewRICALBuilder returns a builder for a RICAL published by provider with the given type
// identifier (e.g. "org.iso.18013.5.1.reader_authentication").
func NewRICALBuilder(provider, ricalType string) *RICALBuilder {
	return &RICALBuilder{r: RICAL{Version: "1.0", Provider: provider, Type: ricalType}}
}

// SetID sets the RICAL's ID field.
func (b *RICALBuilder) SetID(id uint64) *RICALBuilder { b.r.ID = &id; return b }

// SetNextUpdate sets the RICAL's nextUpdate field.
func (b *RICALBuilder) SetNextUpdate(t time.Time) *RICALBuilder {
	u := t.UTC()
	b.r.NextUpdate = &u
	return b
}

// SetNotAfter sets the RICAL's notAfter field.
func (b *RICALBuilder) SetNotAfter(t time.Time) *RICALBuilder {
	u := t.UTC()
	b.r.NotAfter = &u
	return b
}

// SetLatestRICALURL sets the RICAL's latestRicalUrl field.
func (b *RICALBuilder) SetLatestRICALURL(url string) *RICALBuilder {
	b.r.LatestRICALURL = url
	return b
}

// RICALCertOption customizes a RICALCertificateInfo added via AddCertificate.
type RICALCertOption func(*RICALCertificateInfo)

// RICALName sets the Name field on a RICALCertificateInfo.
func RICALName(n string) RICALCertOption { return func(ci *RICALCertificateInfo) { ci.Name = n } }

// RICALIssuingCountry sets the IssuingCountry field on a RICALCertificateInfo.
func RICALIssuingCountry(c string) RICALCertOption {
	return func(ci *RICALCertificateInfo) { ci.IssuingCountry = c }
}

// RICALCertType sets the Type field on a RICALCertificateInfo.
func RICALCertType(t string) RICALCertOption {
	return func(ci *RICALCertificateInfo) { ci.Type = t }
}

// AddCertificate parses der and appends a RICALCertificateInfo derived from it. isTrustAnchor
// marks whether the CA is a trust anchor (DIS Annex F). Parse errors are deferred until Build.
func (b *RICALBuilder) AddCertificate(der []byte, isTrustAnchor bool, opts ...RICALCertOption) *RICALBuilder {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.errs = append(b.errs, fmt.Errorf("vical: parsing RICAL certificate: %w", err))
		return b
	}
	nb, na := cert.NotBefore.UTC(), cert.NotAfter.UTC()
	ci := RICALCertificateInfo{
		Certificate:   append([]byte(nil), der...),
		SerialNumber:  cert.SerialNumber,
		SKI:           append([]byte(nil), cert.SubjectKeyId...),
		IsTrustAnchor: isTrustAnchor,
		AKI:           append([]byte(nil), cert.AuthorityKeyId...),
		Issuer:        append([]byte(nil), cert.RawIssuer...),
		Subject:       append([]byte(nil), cert.RawSubject...),
		NotBefore:     &nb,
		NotAfter:      &na,
	}
	for _, o := range opts {
		o(&ci)
	}
	b.r.CertificateInfos = append(b.r.CertificateInfos, ci)
	return b
}

// Build finalizes the RICAL, surfacing deferred errors.
func (b *RICALBuilder) Build() (*RICAL, error) {
	if err := errors.Join(b.errs...); err != nil {
		return nil, err
	}
	if b.r.Type == "" {
		return nil, errors.New("vical: RICAL type is required")
	}
	if b.r.Date.IsZero() {
		b.r.Date = time.Now().UTC()
	}
	if len(b.r.CertificateInfos) == 0 {
		return nil, errors.New("vical: at least one certificate is required")
	}
	return &b.r, nil
}
