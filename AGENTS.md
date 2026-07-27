# AGENTS.md

Guidance for AI agents (and new contributors) working in this repo. Read this before changing code.

`github.com/MichaelFraser99/go-vical` — a zero-dependency ISO/IEC 18013-5 second-edition (DIS) VICAL (Verified Issuer Certificate Authority List, Annex C) and RICAL (Reader Identity Certificate Authority List, Annex F) library: builds, signs, and verifies COSE_Sign1-signed CBOR trust lists of CA certificates. RICAL support tracks the unpublished DIS and may change. See `doc.go` and `README.md` for the user-facing API.

## Commands

```sh
go test ./...                                   # full suite
go test -coverpkg=./... -coverprofile=c.out ./... && go tool cover -func=c.out  # coverage (keep high; malformed-input paths also fuzzed)
go test -bench . -benchmem -run '^$' ./...      # benchmarks
go test -run '^$' -fuzz FuzzVerify -fuzztime 30s .               # one fuzz target
go vet ./... && gofmt -l .                       # must be clean (gofmt -l prints nothing)
golangci-lint run                                # lint + gosec security checks
govulncheck ./...                                # known-vulnerability scan
```

CI (`.github/workflows/ci.yml`) runs test/vet/gofmt/lint/govulncheck plus a 30s fuzz smoke on every push and PR; a weekly job (`fuzz.yml`) fuzzes each target for 45 minutes against an accumulating cached corpus and, on a crash, opens a PR adding the reproducer under `testdata/fuzz/` (or `internal/cose/testdata/fuzz/`).

One-time local setup (macOS): `brew install golangci-lint pre-commit`, `go install golang.org/x/vuln/cmd/govulncheck@latest`, then `pre-commit install`. The pre-commit hooks (`.pre-commit-config.yaml`) run gofmt, go vet, golangci-lint, and the test suite.

## Layout

One file per concern; each has a shadow `_test.go`. Tests are `package vical_test` (external) unless they need unexported access.

| File | Responsibility |
|---|---|
| `vical.go` | `VICAL` / `CertificateInfo` types, cbor tags, canonical encode/`Decode` |
| `builder.go` | `Builder`: add certs, derive cert-bound fields, assemble a VICAL |
| `sign.go` | `Sign` — build the Sig_structure and produce untagged COSE_Sign1 bytes |
| `verify.go` | `Verify` — signature → profile → chain/validity → decode |
| `profile.go` | Table C.1 signer-cert checks, mdlVICAL EKU OID |
| `trust.go` | chain-to-root (`buildChain`) + lookup helpers (`FindBySKI`/`FindByDocType`/`IsTrusted`) |
| `algorithm.go` | `Algorithm` registry (ES256/384/512, EdDSA), `algForKey`, `WithAlgorithm` hook |
| `rical.go` | `RICAL` / `RICALCertificateInfo` / `TrustConstraint` types, `DecodeRICAL` |
| `rical_builder.go` | `RICALBuilder`: add certs, assemble a RICAL |
| `rical_sign.go` | `SignRICAL` — Sig_structure + untagged COSE_Sign1 bytes, x5chain in the PROTECTED header |
| `rical_verify.go` | `VerifyRICAL` — signature → Table F.1 profile → chain/validity → decode; `TrustAnchors`/`FindBySKI` |
| `internal/cose/` | untagged COSE_Sign1 envelope, Sig_structure, x5chain (protected or unprotected), ECDSA ASN.1↔raw |
| `internal/testca/` | test-only self-signed CA / signer-cert helpers |

## Invariants — do not break these

1. **The Sig_structure is authenticated over the exact received protected-header bytes.** `Verify` builds it from `msg.Protected` verbatim, not a re-encoding — RFC 8152 §4.4, and it closes protected-header malleability.
2. **Never panic on untrusted input.** COSE decode, VICAL decode, and `Verify` return errors, never panic. The fuzz targets guard this.
3. **`Verify` cannot return a VICAL without full trust.** Signature, profile, and chain-to-`roots`-within-validity all run before decode; a failure at any stage returns before the payload is handed back.
4. **Canonical dates.** VICAL `tdate` fields encode as CBOR tag 0 (RFC 3339 UTC) via the configured go-cbor `Encoding` (`Time: TimeRFC3339`) — never plain `cbor.Marshal`.
5. **A type with `MarshalCBOR` must not call `enc.Marshal(itself)`** — use an alias type (like `rawVICAL`) to avoid infinite recursion.
6. **Attacker-facing decode uses hardened limits.** The COSE envelope decoder (`internal/cose`) and the VICAL payload decoder (`vical.go`) decode with `cbor.UntrustedDecoderOptions()` (shallow depth cap, element/pair caps, indefinite-length rejection), not the permissive default `cbor.Unmarshal`. Reverting to the permissive decoder reintroduces a nesting-depth CPU DoS on hostile input (guarded by `dos_test.go`).
7. **VICAL's x5chain is unprotected; RICAL's is protected.** `Sign` places the signer chain in the COSE unprotected header; `SignRICAL` places it in the protected header (DIS Annex F). Don't move either without matching the corresponding `Verify`/`VerifyRICAL` side.
8. **RICAL's signer profile requires no EKU.** `checkRICALProfile` (Table F.1) checks only `contentCommitment` key usage — there is no mdlRICAL OID to check. Don't port the VICAL EKU check over.
9. **RICAL is draft-tracking.** It follows ISO/IEC 18013-5 second-edition (DIS) Annex F, unpublished and subject to change. `isTrustAnchor`/`aki` follow DIS prose absent from its CDDL; `trustConstraints` uses the corrected spelling for the DIS CDDL's `trustContraints` typo.

## Conventions

- **Zero dependencies** beyond `github.com/MichaelFraser99/go-cbor`. Never add another `require` to `go.mod`.
- **Comments: exported-symbol godoc only.** No inline or function-body comments; no doc comments on unexported symbols. Keep godoc succinct.
- **Shadow test files.** New tests go in the `_test.go` shadowing the file under test; don't create ad-hoc test files.
- **TDD.** Write the failing test first, watch it fail, then implement.

## Workflow

Work on `dev`; merge into `main` and keep `main` green (all tests + fuzz seed corpus pass). Commit only when the human explicitly asks.
