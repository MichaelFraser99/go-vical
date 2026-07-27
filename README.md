# go-vical

A zero-dependency Go library for **VICAL** (Verified Issuer Certificate Authority List) and **RICAL** (Reader Identity Certificate Authority List) — the COSE_Sign1-signed CBOR trust lists defined in ISO/IEC 18013-5 second edition (DIS), Annexes C and F. Built for **publishing** these lists (a Provider signing a trust list) and for verifying them. Depends only on [`go-cbor`](https://github.com/MichaelFraser99/go-cbor) and the Go standard library.

> **RICAL is draft-tracking.** It follows the ISO/IEC 18013-5 *second edition (DIS)*, which is not yet published and may change. See [RICAL](#rical) below before depending on it.

```go
import "github.com/MichaelFraser99/go-vical"
```

## Publishing

```go
sign1, err := vical.NewBuilder("My VICAL Provider").
    SetIssueID(7).
    SetNextUpdate(time.Now().AddDate(0, 1, 0)).
    SetNotAfter(time.Now().AddDate(1, 0, 0)).
    AddCertificate(iacaDER, []string{"org.iso.18013.5.1.mDL"}, vical.IssuingCountry("GB")).
    Sign(signer, [][]byte{signerCertDER})
```

`AddCertificate` parses the IACA certificate and **derives** its `serialNumber`, `ski`, `issuer`, `subject`, and validity dates — you supply only the `docType` (required) and any optional metadata. `signer` is a `crypto.Signer`, so an HSM/KMS/PKCS#11 key works as well as an in-memory one. `Sign` produces the untagged COSE_Sign1 bytes, with the signer certificate chain (leaf-first) in the `x5chain` header.

`SetNotAfter` sets the DIS §C.1.7.1 hard expiry — `Verify` rejects the VICAL once `notAfter` has passed. `SetVicalURL` sets the DIS §C.1.7.3 retrieval-endpoint field; this library only carries it, it does not fetch it.

**Signer certificate requirements.** `Sign` does not itself validate the signer certificate, but for the output to pass `Verify` the signer certificate must meet the ISO/IEC 18013-5 Table C.1 profile:

- carry the **mdlVICAL Extended Key Usage OID `1.0.18013.5.1.8`** in `UnknownExtKeyUsage` — use `vical.MDLVICALExtKeyUsageOID()` to get it;
- set the **`contentCommitment`** (non-repudiation) key-usage bit;
- use an EC key on a supported curve (P-256/384/521 or Ed25519).

## Verifying

```go
v, signer, err := vical.Verify(sign1, roots) // roots *x509.CertPool
```

`Verify` checks the COSE_Sign1 signature, validates the signer certificate against the VICAL profile (Table C.1: the `mdlVICAL` EKU, key usage, key/algorithm consistency), builds the certificate chain to `roots` within the validity window, rejects the VICAL if its `notAfter` has passed, and returns the decoded VICAL. Use `vical.At(t)` to verify as of a specific time.

Trust-anchor lookups on the decoded list:

```go
v.FindBySKI(ski)                                  // []CertificateInfo
v.FindByDocType("org.iso.18013.5.1.mDL")
v.IsTrusted(mdlIACACert, "org.iso.18013.5.1.mDL") // bool
```

## RICAL

RICAL (Annex F) lists reader-authority CA certificates instead of issuer CAs. The API mirrors VICAL's:

```go
sign1, err := vical.NewRICALBuilder("My RICAL Provider", "org.iso.18013.5.1.reader_authentication").
    AddCertificate(readerCADER, true /* isTrustAnchor */, vical.RICALIssuingCountry("GB")).
    Sign(signer, [][]byte{signerCertDER})

r, signer, err := vical.VerifyRICAL(sign1, roots)
r.TrustAnchors() // []RICALCertificateInfo marked isTrustAnchor
r.FindBySKI(ski)
```

Two profile differences from VICAL, both enforced by `VerifyRICAL` (Table F.1):

- **`x5chain` is carried in the PROTECTED header**, not unprotected — the signer chain is authenticated as part of the signed payload, unlike VICAL.
- **No Extended Key Usage is required.** There is no mdlRICAL OID; the signer certificate need only set the `contentCommitment` key-usage bit.

**Draft-standard caveat.** RICAL follows the ISO/IEC 18013-5 *second edition (DIS)*, which is unpublished and may change incompatibly. In particular:

- `isTrustAnchor` and `aki` on `RICALCertificateInfo` follow the DIS prose — they're absent from the DIS's own CDDL.
- `trustConstraints` uses the corrected spelling; the DIS CDDL has a typo (`trustContraints`).
- `TrustConstraint` is carried opaquely (`Extensions map[string]any`) because the DIS defines no concrete constraint types yet.

**Not implemented (consumer responsibility):**

- Fetching `vicalURL` / `latestRicalUrl` — this library only parses the field, it does not perform HTTP retrieval.
- Enforcing `TrustConstraint` — the DIS defines no constraints to enforce; the library only parses and carries them through `Verify`/`Decode`.

## Algorithms

| COSE alg | ID | Curve (in-core) |
|---|---|---|
| ES256 | −7 | P-256 |
| ES384 | −35 | P-384 |
| ES512 | −36 | P-521 |
| EdDSA | −8 | Ed25519 |

The spec also permits brainpool curves and Ed448, but Go's standard library implements neither (and `crypto/x509` can't parse brainpool certificates), so they aren't in-core. Register your own implementation with `vical.WithAlgorithm(...)` — note that stdlib chain-building still can't validate brainpool certificates, so exotic-curve trust may need caller-side path validation.

`WithAlgorithm` affects **verification only**: `Sign` always uses a built-in algorithm chosen from the signer's key type, so *publishing* a VICAL under a non-stdlib curve is not supported through the public API.

## Security notes

- **`IsTrusted` is a lookup, not a cryptographic check** — it matches a certificate's Subject Key Identifier + docType against the list, and does not verify the certificate. Call it only with a cert whose chain you have already validated (e.g. the `VerifiedSigner` from `Verify`), never an unauthenticated one.
- **Bound untrusted input size.** `Verify`/`Decode` decode with hardened limits (shallow nesting cap, element/pair caps, indefinite-length rejection) so decode cost stays proportional to input size, but they impose no total-size cap. When accepting VICALs from untrusted sources, cap the byte size first (e.g. `http.MaxBytesReader` / `io.LimitReader`).
- **Treat a decoded `VICAL` as owned.** `Verify`/`Decode` return a plain mutable data structure; don't share it mutably across goroutines or pass it to less-trusted code without copying.
- ECDSA signatures are not canonicalized (COSE does not require low-s), so a COSE_Sign1 blob is not a stable unique identifier — use `vicalIssueID`/`date` from the signed payload for identity or replay checks.

## Design

- **Zero dependencies** beyond `go-cbor` + stdlib (`crypto/ecdsa`, `crypto/ed25519`, `crypto/x509`).
- COSE_Sign1 handling lives in an internal package; the signed `Sig_structure` is authenticated over the exact received protected-header bytes (RFC 8152 §4.4).
- Never panics on malformed input — fuzzed across the COSE decoder, the VICAL decoder, and `Verify`.
