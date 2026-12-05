<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 0 library survey

- **Date:** 2026-12-05
- **Question:** can each tier 1 language build post's v0.1 suites on vetted
  providers, and can its tests derandomize them for known-answer vectors?
- **Evidence:** [`phase0-evidence/`](phase0-evidence/) reproduces every Java
  and Rust claim marked "verified" from pinned, checksummed inputs.

## Summary

| Need | Java (Bouncy Castle 1.87) | Go 1.27.4 stdlib | Rust |
| --- | --- | --- | --- |
| HPKE 0x0051 MLKEM1024-P384, base | Yes, **verified** against draft-05 vectors | Yes (`crypto/hpke`) | Yes, `hpke` 0.15.2, **verified** |
| HPKE 0x0051, PSK mode | Yes, **verified** (see below) | **No PSK mode for any KEM** | Yes, `hpke` 0.15.2, **verified** |
| HPKE 0x0042 ML-KEM-1024, base | Yes, **verified** | Yes | Yes, **verified** |
| Derandomized encapsulation in tests | Base: direct API. PSK: by pinning the provider's random source | **Not from outside the package** | Yes, caller-supplied RNG |
| ML-DSA-87 with context | Yes, **verified** against ACVP | Yes, `crypto/mldsa` (new in 1.27) | Yes, `ml-dsa` 0.1.2 or `libcrux-ml-dsa` |
| HKDF-SHA-384, HMAC-SHA-384, AES-256-GCM | Yes, **verified** against Wycheproof | Yes | Yes |

Draft status: **draft-ietf-hpke-pq-05** (July 2026) is the latest revision; it
expires 2027-01-07. It cites draft-irtf-cfrg-concrete-hybrid-kems-03; revision
-04 changes nothing normative for MLKEM1024-P384. The KDF and AEAD pairings
planned for W-0x0001 to W-0x0003 are exactly the ones the draft publishes
vectors for: Appendix A.6 (0x0051, HKDF-SHA384, AES-256-GCM) and A.3 (0x0042,
HKDF-SHA384, AES-256-GCM). All published PQ vectors are base mode; **no PSK
vectors exist upstream**.

**Decisions put in doubt:** decision 9 (PSK suite in v1) cannot be built on
Go's standard library; see [section 5](#5-decisions-put-in-doubt). Two further
design problems, found while writing the threat model, are in ADRs 0024 and
0025 and need a decision before the Phase 1 spec.

## 1. Java: Bouncy Castle 1.87

Sources read: the `bcprov-jdk18on-1.87-sources.jar` and tag `r1rv87`. The local
`../bc-java` checkout (last commit 2026-08-11) predates 1.87 and does **not**
contain KEM 0x0051, so it was not used as the authority.

### Are KEMs 0x0051 and 0x0042 supported, with PSK mode?

Yes. `org.bouncycastle.crypto.hpke.HPKE` defines `kem_MLKEM1024_P384 = 0x0051`
(class `MLKEMECHybridKEM`, "follows draft-ietf-hpke-pq-05" per the 1.87
release notes) and `kem_ML_KEM_1024 = 0x0042` (class `MLKEM`). Both work with
`mode_base` and `mode_psk`; auth modes throw `UnsupportedOperationException`,
as the draft requires.

Bouncy Castle's own tests check 0x0051 only by round trip; they contain no
known-answer vectors for it. So Phase 0 checked it directly:

- **Base mode:** all six HKDF-based draft-05 vectors (0x0040, 0x0041, 0x0042,
  0x0050, 0x0051 and X-Wing) pass: `DeriveKeyPair` (private and public key),
  private-key deserialisation, derandomized `enc`, all ten seals and opens,
  and all five exports per vector.
- **PSK mode:** no upstream PQ PSK vectors exist. Verified by composition and by
  agreement:
  - Bouncy Castle's key schedule is the same code for every KEM, and it passes
    all 32 RFC 9180 PSK-mode vectors (recipient side);
  - for 0x0042 and 0x0051 with HKDF-SHA384 and AES-256-GCM, Bouncy Castle 1.87,
    Rust `hpke` 0.15.2 and Rust `hpke-rs` 0.8.1 (libcrux backend) produce
    identical `enc`, ciphertext and export from the same inputs;
  - a wrong PSK fails to open.

### Can encapsulation be derandomized for known-answer vectors?

- **Base mode: yes, directly.** `HPKE.setupBaseS(pkR, info, ier)` takes the
  draft's `ikmE` (32 bytes for ML-KEM-1024; 80 bytes for MLKEM1024-P384: 32 for
  ML-KEM, then 48 for the P-384 scalar seed). It reproduces the draft's `enc`.
- **PSK mode: not directly.** `SetupPSKS(pkR, info, psk, psk_id)` has no
  randomness parameter. It reads the encapsulation randomness in one call from
  `CryptoServicesRegistrar.getSecureRandom()`, which tests can replace with
  `setSecureRandomProvider`. Finding: for the EC hybrids, Bouncy Castle then
  reads **more** bytes from the same source for EC point blinding inside
  `ECPoint.normalize()` (observed reads: `[80, 48, 48]` for 0x0051). The pinned
  source must therefore serve `ikmE` first and then a deterministic filler.
  Blinding does not change any output. With that, the randomized API reproduces
  the draft's `enc` exactly in base mode and gives the same `enc` in PSK mode.
- Adopted in ADR 0023: the library always calls the randomized entry points,
  and test builds pin the registrar, so known-answer tests run the production
  code path.

### Is ML-DSA-87 available?

Yes: `MLDSASigner` with `MLDSAParameters.ml_dsa_87`, context strings through
`ParametersWithContext` (up to 255 bytes), hedged signing with
`ParametersWithRandom`, and deterministic signing without it. It passes all 70
NIST ACVP ML-DSA-87 vectors for the pure, external interface: 25 keyGen, 30
sigGen (deterministic and hedged, with contexts) and 15 sigVer (12 correctly
rejected). Note: 1.87 fixed a bug in `verifyMu`; post does not use the
external-mu interface.

### Other findings

- HKDF-SHA-384 (`HKDFBytesGenerator`), HMAC-SHA-384 (`HMac`) and AES-256-GCM
  (`GCMBlockCipher`) pass all 323 relevant Wycheproof vectors.
- 1.87 changed ML-KEM and X-Wing `DeriveKeyPair` relative to 1.86, and
  `MLKEMECHybridKEM` stores private keys as 32-byte seeds. Pinning the exact
  version (ADR 0022) and storing seeds keeps key material stable.
- Malformed `enc` values surface as `IllegalArgumentException` and other
  runtime exceptions, not only `InvalidCipherTextException`; the library must
  map all of them to its uniform errors.
- **bc-fips:** the latest release on Maven Central, 2.1.3, contains no ML-KEM,
  ML-DSA or HPKE classes. The FIPS mode (decision 14) stays deferred.
- The pinned jar's SHA-256 matches Maven Central's published checksum.

## 2. Go (go1.27.4, the latest stable release)

| Need | Option | Status | Derandomizable in tests | Notes |
| --- | --- | --- | --- | --- |
| HPKE 0x0051 and 0x0042, base | `crypto/hpke`: `MLKEM1024P384()`, `MLKEM1024()`, `HKDFSHA384()`, `AES256GCM()` | stable since Go 1.26 | **Sender side: no.** The hooks are unexported. Recipient-side KATs work through `KEM.DeriveKeyPair(ikmR)` and `NewRecipient(enc, ...)` | `NewSender(pk, kdf, aead, info)`, `(*Sender).Seal(aad, pt)`: per-context `info`, per-seal `aad`, as post needs |
| HPKE PSK mode | none | **missing** | n/a | mode 0 and an empty PSK are hard-coded in the key schedule; a future `NewSenderWithPSK` is deferred (golang/go#75300) |
| KEM-level access | none | by design | n/a | `encap`/`decap` are unexported and `KEM` has an unexported method, so no external KEM or key schedule can be plugged in |
| ML-KEM-1024 | `crypto/mlkem` | stable | yes, `crypto/mlkem/mlkemtest.Encapsulate1024` | |
| ML-DSA-87 | `crypto/mldsa`: `MLDSA87()` | stable since Go 1.27 | yes, deterministic signing | context string through options |
| HKDF, HMAC, AES-GCM, SHA-384 | `crypto/hkdf`, `crypto/hmac`, `crypto/aes` + `crypto/cipher`, `crypto/sha512` | stable | n/a | |
| Fallback HPKE | `github.com/cloudflare/circl/hpke` v1.6.5 | has PSK | | **no** 0x0042 or 0x0051, so not a fallback |

`testing/cryptotest.SetGlobalRandom` takes only a `uint64` seed, so it cannot
inject `ikmE`. Open issue golang/go#83018 notes that hybrid `NewPrivateKey` does
not fail rejection sampling as the draft requires; the probability is
negligible for P-384. Go was not installed here, so Go's agreement with the
-05 vectors is inferred: both Rust crates reproduce Go's own vector file
exactly, and its -03-era vectors match -05 for these KEMs.

Sources: <https://pkg.go.dev/crypto/hpke>,
<https://github.com/golang/go/blob/go1.27.4/src/crypto/hpke/hpke.go>,
<https://github.com/golang/go/blob/go1.27.4/src/crypto/hpke/kem.go>,
<https://go.dev/doc/go1.27>, <https://pkg.go.dev/crypto/mldsa>,
<https://github.com/golang/go/issues/75300>,
<https://pkg.go.dev/github.com/cloudflare/circl/hpke>.

## 3. Rust

| Need | Best option | Status | Derandomizable in tests | License |
| --- | --- | --- | --- | --- |
| HPKE 0x0051 and 0x0042, base and PSK | `hpke` 0.15.2 (2026-11-26): `kem::MlKem1024P384`, `kem::MlKem1024`, `OpModeS::Psk` | stable 0.x; no paid audit | yes, `setup_sender_with_rng`; **verified** against draft-05 | MIT OR Apache-2.0 |
| Alternative HPKE | `hpke-rs` 0.8.1 with `hpke-rs-libcrux` (feature `draft-ietf-hpke-pq`) | stable 0.x | yes, `Hpke::new_with_rng`; **verified** | **MPL-2.0** (file-level copyleft; usable unmodified from MIT code, but get a legal check) |
| HPKE in `aws-lc-rs` 1.19.0 | none | missing | | |
| ML-KEM-1024 | `ml-kem` 0.3.4 or `libcrux-ml-kem` 0.0.12 (formally verified) | stable 0.x | yes | MIT/Apache-2.0; Apache-2.0 |
| ML-DSA-87 | `ml-dsa` 0.1.2 (`sign_deterministic`, contexts) or `libcrux-ml-dsa` 0.0.12 | stable 0.x | yes | MIT/Apache-2.0; Apache-2.0 |
| P-384 ECDH | `p384` 0.14.0 | stable | yes | MIT/Apache-2.0 |
| HKDF, HMAC, AES-GCM, SHA-384 | `hkdf` 0.13, `hmac` 0.13, `aes-gcm` 0.11.1, `sha2` 0.11.3 | stable | n/a | MIT/Apache-2.0 |

`aws-lc-rs` has ML-DSA-87, but `PqdsaKeyPair::sign` takes no context string
and has no deterministic option. No standalone crate implements the
MLKEM1024-P384 combiner outside the two HPKE crates. The replay-RNG technique
for `hpke` depends on its undocumented order of RNG reads (as with Bouncy
Castle); pin exact versions.

Sources: <https://crates.io/crates/hpke>, <https://crates.io/crates/hpke-rs>,
<https://docs.rs/aws-lc-rs/1.19.0/aws_lc_rs/>, <https://crates.io/crates/ml-dsa>,
<https://crates.io/crates/ml-kem>, <https://crates.io/crates/p384>.

## 4. What this means for v0.1

- Java can build every v0.1 suite on Bouncy Castle 1.87 alone. No ADR for a
  missing KEM 0x0051 is needed.
- Known-answer vectors are possible for every suite in Java (ADR 0023). Go
  verifies the base-suite vectors on the decrypt side only and uses round trips
  for encryption.
- post's own W-0x0002 vectors become the first PQ PSK-mode vectors anywhere;
  the three-way agreement above makes them trustworthy before Phase 2.
- Proposed for the test-only suite **W-0x8001**: HPKE MLKEM768-P256 (0x0050),
  HKDF-SHA256, AES-128-GCM, base mode. It is a standard HPKE suite with draft-05
  vectors (A.4), Bouncy Castle passes them, Go and Rust support it, and its
  lower security class (NIST category 3) makes the "mixed security classes"
  negative vector natural.

## 5. Decisions put in doubt

> **Outcome (2026-12-05):** the maintainer accepted the recommendation in
> 5.1 (ADR 0026) and option A of ADR 0024. For ADR 0025 the maintainer agreed
> to declare the signature inside the MAC-covered header; what the signature
> covers is still open.

### 5.1 Decision 9 (PSK suite in v1) in Go

Go's standard library cannot produce or open a W-0x0002 stanza, and cannot be
extended to. Options for Phase 2:

1. **Recommended:** Go implements the MLKEM1024-P384 KEM of
   draft-irtf-cfrg-concrete-hybrid-kems and the RFC 9180 key schedule on
   `crypto/mlkem`, `crypto/ecdh`, `crypto/sha3` and `crypto/hkdf`, for the PSK
   suite only. The hard rules allow this only if it reproduces the draft's
   vectors byte for byte; it can be checked against the draft-05 base vectors,
   the RFC 9180 PSK vectors and post's W-0x0002 vectors. Meanwhile, ask
   upstream for PSK support (golang/go#75300) and switch when it lands.
2. Use the Rust core through cgo for W-0x0002 in Go (ADR 0002's fallback). Heavy
   for one suite.
3. Ship Go without W-0x0002 until the standard library supports PSK mode, and
   accept a gap in the interop matrix.
4. Move W-0x0002 out of v1 for every language.

This does not block Phase 1. It needs a decision before Phase 2.

### 5.2 Found while writing the threat model (need a decision before Phase 1)

- **ADR 0024 (Proposed):** the proposed key schedule binds the body and every
  stanza to `format_major`, which makes the planned header transform
  impossible (a 0 to 1 change would force a full re-encrypt). Recommendation:
  bind the body and stanzas to the object (`content_suite_id`, `object_id`,
  `chunk_size_exp`) and keep the version in `K_hdr` only.
- **ADR 0025 (Proposed):** the proposed signature block sits outside the header
  MAC (anyone can strip it) and covers only the header (any co-recipient can
  replace the body under a valid signature). Recommendation: declare the
  signature inside the MAC-covered header and sign header and body in a footer.
