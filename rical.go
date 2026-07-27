package vical

import (
	"math/big"
	"time"
)

// RICAL is a Reader Identity Certificate Authority List as defined by the ISO/IEC 18013-5
// second edition (DIS) Annex F. NOTE: RICAL is defined by a draft standard and may change
// before publication; the isTrustAnchor and aki fields and the trustConstraints spelling
// track the DIS prose and are subject to revision.
type RICAL struct {
	Version          string                 `cbor:"version"`
	Provider         string                 `cbor:"provider"`
	Date             time.Time              `cbor:"date"`
	NextUpdate       *time.Time             `cbor:"nextUpdate,omitzero"`
	NotAfter         *time.Time             `cbor:"notAfter,omitzero"`
	CertificateInfos []RICALCertificateInfo `cbor:"certificateInfos"`
	ID               *uint64                `cbor:"id,omitzero"`
	LatestRICALURL   string                 `cbor:"latestRicalUrl,omitzero"`
	Extensions       map[string]any         `cbor:"extensions,omitzero"`
	Type             string                 `cbor:"type"`
}

// RICALCertificateInfo describes a single reader-authority CA certificate entry in a RICAL.
type RICALCertificateInfo struct {
	Certificate         []byte            `cbor:"certificate"`
	SerialNumber        *big.Int          `cbor:"serialNumber"`
	SKI                 []byte            `cbor:"ski"`
	IsTrustAnchor       bool              `cbor:"isTrustAnchor"`
	AKI                 []byte            `cbor:"aki,omitzero"`
	Type                string            `cbor:"type,omitzero"`
	TrustConstraints    []TrustConstraint `cbor:"trustConstraints,omitzero"`
	Name                string            `cbor:"name,omitzero"`
	IssuingCountry      string            `cbor:"issuingCountry,omitzero"`
	StateOrProvinceName string            `cbor:"stateOrProvinceName,omitzero"`
	Issuer              []byte            `cbor:"issuer,omitzero"`
	Subject             []byte            `cbor:"subject,omitzero"`
	NotBefore           *time.Time        `cbor:"notBefore,omitzero"`
	NotAfter            *time.Time        `cbor:"notAfter,omitzero"`
	Extensions          map[string]any    `cbor:"extensions,omitzero"`
}

// TrustConstraint expresses conditions under which end-entity certificates chaining to a RICAL
// CA are trusted. The DIS defines no concrete constraints; this type carries them opaquely.
type TrustConstraint struct {
	Extensions map[string]any `cbor:"extensions,omitzero"`
}

type rawRICAL RICAL

// MarshalCBOR encodes r as canonical CBOR.
func (r *RICAL) MarshalCBOR() ([]byte, error) { return enc.Marshal((*rawRICAL)(r)) }

// DecodeRICAL parses the CBOR bytes of an unwrapped RICAL payload. It does NOT unwrap or verify
// a signed (COSE_Sign1) RICAL — for signed bytes use VerifyRICAL.
func DecodeRICAL(data []byte) (*RICAL, error) {
	var r rawRICAL
	if err := dec.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	out := RICAL(r)
	return &out, nil
}
