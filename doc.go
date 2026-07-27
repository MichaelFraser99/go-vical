// Package vical builds, signs, and verifies VICALs and RICALs from ISO/IEC
// 18013-5 second edition (DIS): COSE_Sign1-signed CBOR trust lists of CA
// certificates. It depends only on github.com/MichaelFraser99/go-cbor and the
// standard library.
//
// A VICAL (Verified Issuer Certificate Authority List, Annex C) lists issuer
// (IACA) certificates. A RICAL (Reader Identity Certificate Authority List,
// Annex F) lists reader-authority certificates; RICAL support tracks the DIS
// and is subject to change before the standard is published (see "RICAL"
// below).
//
// # Publishing a VICAL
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
// bytes, with the signer certificate chain (leaf-first) in the unprotected
// x5chain header, and picks the COSE algorithm from the signer's key type.
//
// # Verifying a VICAL
//
// [Verify] checks the signature, validates the signer certificate against the
// VICAL profile, builds a chain to roots within the validity window, checks
// notAfter if set, and returns the decoded list only if all of that succeeds:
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
// # RICAL
//
// RICAL follows the same publish/verify shape as [NewBuilder]/[Verify], with
// two profile differences: the signer chain goes in the PROTECTED x5chain
// header (not unprotected), and the signer profile (Table F.1) requires only
// the contentCommitment key usage — no Extended Key Usage OID exists for
// RICAL. Build a list with [NewRICALBuilder], add each reader-authority
// certificate, then [RICALBuilder.Sign] with a [crypto.Signer]:
//
//	sign1, err := vical.NewRICALBuilder("My RICAL Provider", "org.iso.18013.5.1.reader_authentication").
//	    AddCertificate(readerCADER, true).
//	    Sign(signer, [][]byte{signerCertDER})
//
// [VerifyRICAL] checks the signature, validates the signer certificate
// against the RICAL profile, builds a chain to roots within the validity
// window, and returns the decoded list only if all of that succeeds:
//
//	r, signer, err := vical.VerifyRICAL(sign1, roots)
//
// [RICAL] is defined by ISO/IEC 18013-5 second edition (DIS) Annex F, which is
// not yet published and may change. The isTrustAnchor and aki fields follow the
// DIS prose rather than its CDDL (which omits them), and trustConstraints uses
// the corrected spelling for the DIS CDDL's "trustContraints" typo. This
// package does not implement latestRicalUrl/vicalURL retrieval or enforce
// [TrustConstraint] — both are consumer responsibilities.
//
// # Algorithms
//
// The built-in algorithms are ES256 (P-256), ES384 (P-384), ES512 (P-521), and
// EdDSA (Ed25519). The spec also permits brainpool curves and Ed448, which the
// standard library does not implement; register a verifier for one with
// [WithAlgorithm] and [NewAlgorithm]. WithAlgorithm affects verification only —
// Sign always uses a built-in algorithm.
package vical
