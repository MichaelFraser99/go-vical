package vical

import (
	"errors"
	"math/big"
	"time"

	cbor "github.com/MichaelFraser99/go-cbor"
)

// VICAL is a Verified Issuer Certificate Authority List as defined by
// ISO/IEC 18013-5:2021 Annex C.
type VICAL struct {
	Version          string            `cbor:"version"`
	VICALProvider    string            `cbor:"vicalProvider"`
	Date             time.Time         `cbor:"date"`
	VICALIssueID     *uint64           `cbor:"vicalIssueID,omitzero"`
	NextUpdate       *time.Time        `cbor:"nextUpdate,omitzero"`
	NotAfter         *time.Time        `cbor:"notAfter,omitzero"`
	CertificateInfos []CertificateInfo `cbor:"certificateInfos"`
	Extensions       map[string]any    `cbor:"extensions,omitzero"`
	VicalURL         string            `cbor:"vicalURL,omitzero"`
}

// CertificateInfo describes a single issuer CA certificate entry within a VICAL.
type CertificateInfo struct {
	Certificate         []byte         `cbor:"certificate"`
	SerialNumber        *big.Int       `cbor:"serialNumber"`
	SKI                 []byte         `cbor:"ski"`
	DocType             []string       `cbor:"docType"`
	CertificateProfile  []string       `cbor:"certificateProfile,omitzero"`
	IssuingAuthority    string         `cbor:"issuingAuthority,omitzero"`
	IssuingCountry      string         `cbor:"issuingCountry,omitzero"`
	StateOrProvinceName string         `cbor:"stateOrProvinceName,omitzero"`
	Issuer              []byte         `cbor:"issuer,omitzero"`
	Subject             []byte         `cbor:"subject,omitzero"`
	NotBefore           *time.Time     `cbor:"notBefore,omitzero"`
	NotAfter            *time.Time     `cbor:"notAfter,omitzero"`
	Extensions          map[string]any `cbor:"extensions,omitzero"`
}

var (
	enc cbor.Encoding
	dec cbor.Decoding
)

func init() {
	e, err := cbor.EncoderOptions{Time: cbor.TimeRFC3339}.Encoding()
	if err != nil {
		panic(err)
	}
	opts := cbor.UntrustedDecoderOptions()
	opts.MaxStringLength = 0
	d, err := opts.Decoding()
	if err != nil {
		panic(err)
	}
	enc, dec = e, d
}

type rawVICAL VICAL

// MarshalCBOR encodes v as canonical CBOR.
func (v *VICAL) MarshalCBOR() ([]byte, error) { return enc.Marshal((*rawVICAL)(v)) }

// Decode parses the CBOR bytes of an unwrapped VICAL payload into a VICAL. It does NOT
// unwrap or verify a COSE_Sign1-signed VICAL — for signed bytes (as returned by Sign) use
// Verify instead.
func Decode(data []byte) (*VICAL, error) {
	var v rawVICAL
	if err := dec.Unmarshal(data, &v); err != nil {
		if len(data) > 0 && data[0]>>5 == 4 {
			return nil, errors.New("vical: input is a CBOR array, not a VICAL payload; use Verify to decode a signed (COSE_Sign1) VICAL")
		}
		return nil, err
	}
	out := VICAL(v)
	return &out, nil
}
