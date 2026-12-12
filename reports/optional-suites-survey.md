<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Optional suites: library and standards survey

Step 1 of the optional-suites trials, 2026-12-11. It covers the five trial
algorithms (HQC-256, FrodoKEM-1344-SHAKE, SLH-DSA-SHAKE-256s, MAYO-5,
FAEST-256) in the three tier 1 languages, and the standards each one
follows. The decisions that follow from it are ADR 0055 (combiner), ADR
0056 (size limits), ADR 0057 (policy) and ADR 0058 (one signature or two).

## Method

- **Java:** Bouncy Castle `bcprov-jdk18on` 1.87, the pinned version.
  - Main sources come from the 1.87 `-sources.jar`. They are byte-identical, for all five packages, to bc-java tag `r1rv87` (dd1e61c, 2026-11-12).
  - Tests come from that tag.
  - Known-answer files come from bc-test-data, which has no tags. The survey used commit 554cb4f (2026-11-10), the last commit before the 1.87 tag.
- **Go and Rust:** crate and module sources from crates.io, the Go module proxy and GitHub, read as data. Nothing was built or run.
  - "KATs pass" means the repository has a test against upstream vectors and its CI runs it.
- **Standards:** primary sources:
  - datatracker.ietf.org and the IETF archive;
  - csrc.nist.gov and the NIST ACVP-Server repository;
  - pqc-hqc.org and gitlab.com/pqc-hqc/hqc;
  - frodokem.org;
  - bsi.bund.de;
  - the MAYO and FAEST project pages.
- **Checks done in this repository's session:**
  - The HQC-256 KAT that BC 1.87 tests against is byte-identical to the reference implementation's `kats/ref/hqc-5/PQCkemKAT_32.rsp` at tag `v5.1.0` (SHA-256 `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb`).
  - The parameter classes were spot-checked against the cited spec dates.
- Cells that could not be confirmed from a source say **unverified**.

## Standards status

| Algorithm | Standard | Revision to pin | Notes |
| --- | --- | --- | --- |
| HQC-256 | No FIPS 207 draft exists (the CSRC FIPS list ends at 205; `/pubs/fips/207/ipd` is 404) | HQC v5.1: specification of 2026-11-09, reference implementation `v5.1.0` (commit 06567cc, 2026-10-26) | v5.1 raises the weights (HQC-5: 132/150), changes the XOF domain separation and the GF(2^8) polynomial, and makes the 32-byte seed the decapsulation key. A specification dated **2026-10-12** also exists; its text writes `XOF.Init(seedKEM)`, while the reference code (and the 11-09 text) absorbs `seedKEM ‖ k`. BC 1.87 cites 10-12 but follows the code, and its KATs match `v5.1.0`. |
| FrodoKEM-1344-SHAKE | ISO/IEC 18033-2:2006/Amd 2:2026 (June 2026 per BSI and frodokem.org; the ISO page itself was not reachable) | The salted FrodoKEM of Amd 2 | eFrodoKEM (unsalted, the old round-3 FrodoKEM) "MUST NOT be used" when one public key may see 2^8 or more ciphertexts. draft-longa-cfrg-frodokem-04 (2026-12-05) is an individual draft. BSI TR-02102-1 (2026-01) accepts FrodoKEM-976 and -1344 in hybrids. |
| SLH-DSA-SHAKE-256s | FIPS 205 (final) | FIPS 205 | NIST ACVP vectors: `usnistgov/ACVP-Server` `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/`, with SHAKE-256s, deterministic and randomized, internal, external pure and pre-hash groups. |
| MAYO-5 | NIST additional signatures, round 3 (NIST IR 8610, 2026-05-14) | Round 3 specification (2026-08-31) | Round 3 added a linear term to the verification equation after claw-finding attacks in 2026-08 put MAYO-5 up to 2^24 below its target. Round 2 and round 3 share keys and produce different signatures. |
| FAEST-256 | NIST additional signatures, round 3 | FAEST v3.0 (2026-09-01) | v3 is not compatible with v2: signature sizes changed (256s 20,696 to 16,626; 256f 26,548 to 20,856). |
| Classic McEliece (out of scope) | ISO Amd 2 | n/a | BSI advised against new use on 2026-10-01 (note of 2026-09-29), citing eprint 2026/1630 and 2026/1984 (heuristic key recovery from about 2^89 to 2^148 against claimed levels of 2^151 and up; not peer-reviewed, "none of this is close to practical"). On hold is right. |

Hybrid KEM drafts (for ADR 0055):

| Draft | Revision | What matters here |
| --- | --- | --- |
| draft-irtf-cfrg-hybrid-kems | -12 (2026-07-06) | Frameworks UG, UK, CG, CK. UG: universal combiner over both shared secrets, ciphertexts and keys; no C2PRI needed; nominal group for the traditional side. No test vectors for any generic framework. A "Hybrid KEM Labels" IANA registry (first come, first served). |
| draft-irtf-cfrg-concrete-hybrid-kems | -04 (2026-07-06) | MLKEM768-P256, MLKEM1024-P384 and X-Wing, all CG; PRG SHAKE256, KDF SHA3-256; P-384 Nelem 97, Nseed 48; vectors in Appendix B. -04 is editorial for MLKEM1024-P384 against the -03 that post cites. |
| draft-ietf-hpke-pq | -05 (2026-07-06) | KEM IDs 0x0050, 0x0051, 0x647a; no HQC or FrodoKEM. Builds on draft-ietf-hpke-hpke (-06, 2026-10-29). |
| RFC 9180, draft-ietf-hpke-hpke-06 | | No private-use range of KEM identifiers. |

## Sizes

All in bytes. KEM sizes are from the BC 1.87 parameter classes, checked
against the specifications. Signature sizes are from the parameter classes
and every entry of the KAT files.

| KEM | Public key | Private key | Ciphertext | Shared secret | Source |
| --- | --- | --- | --- | --- | --- |
| HQC-256 (v5.1) | 7237 | 32 (seed) | 14,421 | 32 | HQC v5.1 spec; BC `HQCParameters.hqc256` |
| HQC-256 (v5.0, for comparison) | 7237 | 7333 (32 compressed) | 14,421 | 32 | v5.0 spec |
| FrodoKEM-1344-SHAKE (salted, Amd 2) | 21,520 | 43,088 | 21,696 | 32 | FrodoKEM spec; BC `FrodoKEMParameters.frodokem1344shake` |
| eFrodoKEM-1344-SHAKE (= round 3) | 21,520 | 43,088 | 21,632 | 32 | BC `efrodokem1344shake` |
| ML-KEM-1024 (today, for comparison) | 1568 | 64 (seed) | 1568 | 32 | FIPS 203 |

| Hybrid wrap suite (ADR 0055) | Public key | Private key (seed) | `enc` | Stanza (32-byte key ID) |
| --- | --- | --- | --- | --- |
| W-0x0001 MLKEM1024-P384 (today) | 1665 | 32 | 1665 | 1752 |
| W-0x8101 HQC256-P384 | 7334 | 48 | 14,518 | 14,605 |
| W-0x8103 FRODO1344SHAKE-P384 | 21,617 | 112 | 21,793 | 21,880 |

| Signature | Public key | Private key | Signature | Source |
| --- | --- | --- | --- | --- |
| ML-DSA-87 (today, for comparison) | 2592 | 32 (seed) | 4627 | FIPS 204 |
| SLH-DSA-SHAKE-256s | 64 | 128 | 29,792 | FIPS 205; BC `SLHDSAParameters.shake_256s` |
| MAYO-5 (round 2 and round 3) | 5554 | 40 | 964 | MAYO specs; BC `MayoParameters.mayo5` |
| FAEST-256s (v2.0, BC 1.87) | 48 | 48 | 20,696 | BC `FaestParameters.faest_256s` |
| FAEST-256f (v2.0, BC 1.87) | 48 | 48 | 26,548 | BC `FaestParameters.faest_256f` |
| FAEST-256s / 256f (v3.0, current) | 48 | 48 | 16,626 / 20,856 | FAEST v3.0 spec |

Corrections to the summary's sizes:

- **HQC ciphertext:** the summary's "about 14 KB" is right (14,421).
- **FrodoKEM ciphertext:** the summary's "about 21 KB" is right. The salted ciphertext is 21,696, not round 3's 21,632.

## Library availability

| Algorithm | Java | Go | Rust |
| --- | --- | --- | --- |
| HQC-256 | **BC 1.87: yes**, v5.1.0 | **No.** go-hqc (MIT, pure Go) exists but tracks a pre-v5.1 commit, has one maintainer, and is unaudited | **Not yet.** RustCrypto `hqc-kem` 0.1.0-rc.2 is the best candidate (BINSEC constant-time checks in CI), but tracks pre-v5.1 commit 161cd4f; `purecrypto` claims v5.1 but fails maturity |
| FrodoKEM-1344-SHAKE (salted) | **BC 1.87: yes** | **No.** circl has FrodoKEM-640 only (round 3); kuking/go-frodokem is round 3 and abandoned since 2021 | **Yes, with caveats.** RustCrypto `frodo-kem` 0.1.0 (0.2.0 unreleased) implements salted Amd 2 and passes all 1200 official KATs; unaudited; keep the `openssl` feature off |
| SLH-DSA-SHAKE-256s | **BC 1.87: yes**, FIPS 205 (external-interface tests missing in 1.87) | **Only outside the standard library.** circl 1.6.5 (BSD-3) implements FIPS 205, but its CI skips the "s" sets and it adds x/crypto and x/sys, which ADR 0033 forbids without an ADR | **Yes.** RustCrypto `slh-dsa` 0.2.0; unaudited; its repository has no ACVP SHAKE-256s groups, so post must add them |
| MAYO-5 | **BC 1.87: round 2 only** (round 3 KATs were added to bc-test-data after 1.87) | **No** implementation found | **No.** `pq-mayo` 0.6.0 is round 2 with no licence file; `quadric-mayo` 0.2.3 is round 3 but 10 days old with one author |
| FAEST-256 | **BC 1.87: v2.0 only** (superseded by v3.0) | **No** implementation found | **No.** `faest` 0.3.0 is v2; a v3 port is on a branch |

Corrections to the summary (`claude/post-optional-algorithms.md`):

- **Go has no permissive HQC:** wrong. go-hqc is MIT-licensed. It fails on maturity and revision, not on licence.
- **Rust has frodo-kem, slh-dsa and hqc-kem:** right, but `hqc-kem` implements a pre-v5.1 HQC and cannot reproduce v5.1 vectors.
- **Java (BC 1.87) covers every trial:** only for HQC, FrodoKEM and SLH-DSA at the current revisions. For MAYO and FAEST it covers superseded revisions (round 2 and v2.0).

## Java (Bouncy Castle 1.87) in detail

| | HQC-256 | FrodoKEM-1344-SHAKE | SLH-DSA-SHAKE-256s | MAYO-5 | FAEST-256 |
| --- | --- | --- | --- | --- | --- |
| Classes | `pqc.crypto.hqc`: `HQCKeyPairGenerator`, `HQCKEMGenerator`, `HQCKEMExtractor`, `HQCParameters.hqc256` | `crypto.generators.FrodoKEMKeyPairGenerator`, `crypto.kems.FrodoKEMGenerator` / `FrodoKEMExtractor`, `FrodoKEMParameters.frodokem1344shake` | `crypto.generators.SLHDSAKeyPairGenerator`, `crypto.signers.SLHDSASigner`, `SLHDSAParameters.shake_256s` | `pqc.crypto.mayo`: `MayoKeyPairGenerator`, `MayoSigner`, `MayoParameters.mayo5` | `pqc.crypto.faest`: `FaestKeyPairGenerator`, `FaestSigner`, `FaestParameters.faest_256s` / `faest_256f` |
| Revision | v5.1 (`HQCParameters.java:7` cites the 2026-10-12 spec; KATs match reference `v5.1.0`) | Salted, ISO Amd 2 (`efrodokem1344shake` is the unsalted one) | FIPS 205, pure and pre-hash, context up to 255 bytes | Round 2 | v2.0 (`package-info` says "round 3"; the code is v2.0) |
| KATs in the 1.87 tests | `HQCTest`: `hqc/hqc-5/PQCkemKAT_32.rsp`, all entries; SHA-256 `e5066df4…51095edb` | `FrodoKEMVectorTest`: `frodo/frodokem1344shake.rsp`, sampled; SHA-256 `05cdb3da…79f288dd` | `SLHDSATest`: ACVP sample sets `SLH-DSA-{keyGen,sigGen,sigVer}.txt`, internal interface only (10, 14 and 9 SHAKE-256s cases) | `MayoTest`: `mayo/PQCsignKAT_40_MAYO_5.rsp`, sampled; SHA-256 `828e5c3e…696930ac` | `FaestKatTest`: `faest/PQCsignKAT_faest_256{s,f}.rsp`, **first 3 entries only**; SHA-256 `51ae5815…21a5773a` / `d7764e47…ee3706627` |
| Constant time | Claimed. Table-free GF, constant-time sampler, `cmov` in decapsulation. Three secret-dependent leaks were fixed in 1.85 to 1.87 (CVE-2026-18040 in 1.87) | Claimed. `ctverify` and `cmov` in decapsulation, constant-time CDF sampler | None stated (hash-based) | Partial: echelon form and back-substitution are constant time; the rank check branches, as in the reference | Claimed ("strictly constant-time"); early exits in the grind check fixed in 1.87 |
| Derandomizable keygen | Yes: seed constructor `HQCPrivateKeyParameters(params, seed)`, or an injected `SecureRandom` | Injected `SecureRandom` only (one 112-byte draw) | Yes: `internalGenerateKeyPair(skSeed, skPrf, pkSeed)` | Injected `SecureRandom` (40 bytes) | Injected `SecureRandom` (32 bytes with rejection, then 16) |
| Derandomizable encaps or sign | Injected `SecureRandom` only (m 32 bytes, then salt 16) | Injected `SecureRandom` only (`mu ‖ salt`, 96 bytes) | Yes: deterministic by default; hedged with `ParametersWithRandom` | Injected `SecureRandom` only (R, 40 bytes) | Injected `SecureRandom` only (rho, 32 bytes) |
| Licence | MIT-style (BC) | same | same | same | same |

None of the KEM or signing APIs takes the randomness as an argument. The
vector generator must inject the test randomness source (ADR 0023), so
the vectors depend on the order and size of each library's draws, as
listed. A provider update that changes the draw order changes the
vectors, and `ProviderPinTest` will catch it.

## Go and Rust in detail

| Algorithm | Go candidate | Meets the bar? | Rust candidate | Meets the bar? |
| --- | --- | --- | --- | --- |
| HQC-256 | shurlinet/go-hqc v0.1.1 (MIT, pure Go, std-only) | No: pre-v5.1, one maintainer, author-generated vectors only, unaudited | RustCrypto `hqc-kem` 0.1.0-rc.2 (MIT OR Apache-2.0) | No, for now: pre-v5.1 (`dk` 7333 bytes), release candidate, unaudited. Re-check when it tracks v5.1 |
| FrodoKEM-1344-SHAKE | none | No | RustCrypto `frodo-kem` 0.1.0 (Apache-2.0 OR MIT; salted and eFrodo; all 1200 official KATs in CI; seeded keygen and `encapsulate(mu, salt)` for vectors) | Yes, with caveats: unaudited, constant time claimed but not machine-checked, wait for 0.2.0, `openssl` feature off. `frodo-kem-rs` 0.10.0 is the upstream and a second choice |
| SLH-DSA-SHAKE-256s | cloudflare/circl 1.6.5 `sign/slhdsa` (BSD-3; seeded keygen, deterministic signing) | Only by ADR: it breaks the standard-library-only rule (ADR 0033) and its CI skips the "s" ACVP sets | RustCrypto `slh-dsa` 0.2.0 (Apache-2.0 OR MIT; `slh_keygen_internal`, `opt_rand`) | Yes, with caveats: unaudited, and post's own tests must add the full ACVP SHAKE-256s groups |
| MAYO-5 | none | No | `pq-mayo` 0.6.0 (round 2, no licence file); `quadric-mayo` 0.2.3 (round 3, 10 days old) | No |
| FAEST-256 | none | No | `faest` 0.3.0 (v2) | No |
| (all) | liboqs-go (cgo bindings) | No: C bindings | `pqcrypto-*` (PQClean bindings), `oqs` (liboqs) | No: C bindings |

No library for any of these algorithms, in any language, has an
independent audit for them.

## What this means for the trials

| Trial | Java | Go | Rust | Recommendation |
| --- | --- | --- | --- | --- |
| T1 S-0x0002 SLH-DSA-SHAKE-256s | Yes | Only with an ADR for circl (a first non-standard-library dependency) | Yes (`slh-dsa`) | Go ahead in Java and Rust. Decide the Go dependency separately. Add ACVP external-interface vectors to post's provider conformance data, since BC 1.87 tests only the internal interface |
| T2 W-0x8103 FRODO1344SHAKE-P384 | Yes | No | Yes (`frodo-kem`, once 0.2.0 is released) | Go ahead after ADR 0055 and ADR 0056 are accepted |
| T3 W-0x8101 HQC256-P384 | Yes (v5.1.0) | No | No | Go ahead in Java after ADR 0055 is accepted, **pinned to v5.1 (2026-11-09 / reference v5.1.0), not the 2026-10-12 text** (see below). BC's HQC is young: three secret-dependent leaks fixed in releases 1.85 to 1.87 |
| T4 S-0x8101 MAYO-5 | Round 2 only | No | No | **Defer** until Bouncy Castle ships round 3: a round 2 trial would pin a revision with a known security shortfall and signatures that round 3 readers reject |
| T5 S-0x8102 FAEST-256 | v2.0 only | No | No | **Skip** (as the task allows): no vetted implementation of the current v3.0 |

## Points that need the maintainer

1. **HQC revision.** The task pins "the HQC specification of 2026-10-12". That text's seed handling differs from the reference code. No implementation follows the text, and the published KATs match the code, which the 2026-11-09 text also describes. Recommended pin:
   - HQC v5.1 as of the 2026-11-09 specification;
   - reference implementation `v5.1.0` (06567cc);
   - KAT SHA-256 `e5066df4…51095edb`.

   This is what BC 1.87 implements.
2. **MAYO and FAEST.** The task asks for both in Java. BC 1.87 has only superseded revisions. The recommendation is to defer T4 and skip T5.
3. **Lifecycle and ranges.** The task's "state Proposed" and S-0x0002 in the standard range conflict with spec 11.3, 11.4 and ADR 0036. ADR 0057 proposes how to reconcile them.
4. **The combiner rule.** ADR 0055 needs an exception to CLAUDE.md's combiner rule, because the generic framework has no published vectors.
5. **Go SLH-DSA.** A port needs circl, which would be the Go library's first dependency outside the standard library (ADR 0033).

## Gate 1 decisions (2026-12-12)

- **ADR 0055 is not approved.** The maintainer requires published test
  vectors for the hybrid combiner before any implementation. T2
  (FrodoKEM) and T3 (HQC) wait for them.
- **ADR 0057 is accepted.**
- **HQC pin:** v5.1 as of the 2026-11-09 specification, reference
  implementation `v5.1.0`, as recommended in point 1. This replaces the
  task's 2026-10-12 pin.
- **Go stays out of the trials.** No circl dependency.
- **ADR 0056:** pending; the maintainer asked for more detail on its
  consequences.
