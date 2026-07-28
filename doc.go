// Package vical builds, signs, and verifies ISO/IEC 18013-5:2021 VICALs
// (Verified Issuer Certificate Authority Lists, Annex C): a COSE_Sign1-signed
// CBOR trust list of issuer CA certificates. It depends only on
// github.com/MichaelFraser99/go-cbor and the standard library.
//
// # Publishing
//
// Build a list with [NewBuilder], add each issuer (IACA) certificate, then Sign
// with a [crypto.Signer] (an in-memory key, or an HSM/KMS handle):
//
//	sign1, err := vical.NewBuilder("My VICAL Provider").
//	    SetIssueID(7).
//	    AddCertificate(iacaDER, []string{"org.iso.18013.5.1.mDL"}, vical.IssuingCountry("GB")).
//	    Sign(signer, [][]byte{signerCertDER})
//
// [Builder.AddCertificate] parses each IACA certificate and derives its
// serialNumber, ski, issuer, subject, and validity dates; you supply only the
// docType and any optional metadata. Sign produces the untagged COSE_Sign1
// bytes, with the signer certificate chain (leaf-first) in the x5chain header,
// and picks the COSE algorithm from the signer's key type.
//
// # Verifying
//
// [Verify] checks the signature, validates the signer certificate against the
// VICAL profile, builds a chain to roots within the validity window, and returns
// the decoded list only if all of that succeeds:
//
//	v, signer, err := vical.Verify(sign1, roots) // roots *x509.CertPool
//
// Use [At] to verify as of a specific time. The returned [VICAL] carries
// [VICAL.FindBySKI], [VICAL.FindByDocType], and [VICAL.IsTrusted] for
// trust-anchor lookups — note that IsTrusted is an identifier lookup, not a
// cryptographic check (see its documentation).
//
// # Signer certificate profile
//
// For Sign output to pass Verify, the signer certificate must meet the
// ISO/IEC 18013-5 Table C.1 profile: it must carry the mdlVICAL Extended Key
// Usage OID (see [MDLVICALExtKeyUsageOID]), set the contentCommitment key-usage
// bit, and use a supported key. Sign does not enforce this; Verify does.
//
// # Algorithms
//
// The built-in algorithms are ES256 (P-256), ES384 (P-384), ES512 (P-521), and
// EdDSA (Ed25519). The spec also permits brainpool curves and Ed448, which the
// standard library does not implement; register a verifier for one with
// [WithAlgorithm] and [NewAlgorithm]. WithAlgorithm affects verification only —
// Sign always uses a built-in algorithm.
package vical
