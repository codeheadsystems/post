# Build `post`: Phase 0 and Phase 1

You are starting a new open-source project called **post** (always lower case): an MIT-licensed, post-quantum envelope encryption format with one language-neutral specification and native libraries in several languages. This session covers Phase 0 (foundations) and Phase 1 (spec v0.1 and the Java reference library). Later phases (Go, Rust, upgrade runner, CLI, 1.0) are out of scope, but nothing you build may block them.

The full plan is in `docs/plan.md` (exported from the planning doc). Read it first. Where this prompt and the plan disagree, this prompt wins; tell me about the disagreement.

## What post is

- **Spec-first.** The specification, the algorithm registry and the test vectors are the product. Each language library proves itself by passing the shared vectors.
- **Upgrade-first.** Every object names its format version and its algorithm suites. Every suite has a lifecycle (Proposed, Active, Deprecated, Retired, Withdrawn). Every released combination has a defined upgrade path to the current one.
- **No import from other formats.** post never reads JWE, CMS, age, AWS Encryption SDK or Tink objects.
- **No new primitives.** ML-KEM, ECDH, HPKE, AES-GCM, HKDF, HMAC and ML-DSA come from vetted providers (Bouncy Castle in Java). post writes the format layer only.

## Settled decisions (do not reopen; record each as an ADR in Phase 0)

| # | Decision |
| --- | --- |
| 1 | Header encoding: custom length-prefixed binary, big-endian, fixed field order, exactly one valid encoding per header |
| 2 | Native library per language; a Rust core with bindings is only a fallback for languages without post-quantum HPKE |
| 3 | Tier 1 languages: Java (reference), Go, Rust. Tier 2 after 1.0: Python, TypeScript, .NET |
| 4 | Name: post |
| 5 | License: MIT for code, spec, registry and vectors; SPDX headers in every file |
| 6 | Default wrap suite: hybrid MLKEM1024-P384 through HPKE |
| 7 | No X-Wing suite |
| 8 | CNSA 2.0 profile ships in v1: pure ML-KEM-1024 |
| 9 | PSK wrap suite ships in v1 (HPKE PSK mode, PSK from the key provider) |
| 10 | Optional ML-DSA-87 sender signatures in v1; composite signatures later |
| 11 | Chunk size chosen per object from a fixed set, 64 KiB default |
| 12 | Deprecation window: at least 2 minor releases and 12 months, emergencies excepted |
| 13 | Recipient keys: raw encoded public key plus a thumbprint-style key ID, with a JWK mapping defined |
| 14 | FIPS-only mode: a Java setting backed by bc-fips once bc-fips covers ML-KEM |
| 15 | CMS/JWE export: later, export only |
| 16 | Spec license: MIT |
| 17 | Build post rather than adopt Tink; borrow Tink's keyset model, cross-language test discipline and misuse-resistant API style |

## Wire format (v0.1 proposal; refine in the spec, record changes as ADRs)

```text
preamble        magic (4 bytes) | format_major (u16)
content_header  content_suite_id (u16) | object_id (32 random bytes)
                | chunk_size_exp (u8) | extensions[] (type u16 with critical bit, length, value)
recipients[]    wrap_suite_id (u16) | key_id (length-prefixed)
                | enc (KEM ciphertext) | sealed_dek (HPKE ciphertext)
header_mac      HMAC-SHA-384(K_hdr, preamble .. recipients)
signature?      sig_suite_id (u16) | signer_key_id | signature over preamble .. header_mac
body            chunk_0 .. chunk_n, AES-256-GCM
```

- **Pre-1.0 objects use `format_major = 0`.** 1.0 freezes `format_major = 1`, which gives the header-transform upgrade a real test case.
- **Magic:** propose a value in an ADR. It must not be plain ASCII text that collides with common file or protocol prefixes.
- **The parser is strict.** Reject duplicate fields, trailing bytes, non-minimal lengths, unknown versions, unknown suites, unknown critical extensions, and anything over a documented size limit (number of recipients, key ID length, header size). Ignore unknown non-critical extensions, but keep their bytes on re-wrap.
- **The MAC and signature cover raw bytes as read.** Never re-encode a header to verify it.

## Key schedule (proposal; exact labels go in the spec)

- **DEK:** 32 random bytes per object.
- **Stanza seal:** HPKE with `info = "post/<major>/stanza" || SHA-384(preamble || content_header)` and `aad = key_id`, so a stanza cannot be moved to another object.
- **K_hdr:** HKDF-SHA-384(DEK, salt = object_id, info = "post/<major>/header").
- **K_body:** HKDF-SHA-384(DEK, salt = object_id, info = "post/<major>/body" || content_suite_id).
- **Chunk nonce:** 11-byte big-endian counter || 1-byte last-chunk flag. Chunk AAD = SHA-384(preamble || content_header).
- **Empty plaintext:** a single final empty chunk.

Recipient stanzas are not in the body's AAD, so re-wrap rewrites only the stanzas and the header MAC; the body is untouched. The header MAC commits the object to one DEK. Verify it before any plaintext leaves the library.

## Registry v1

One machine-readable registry file (format your choice, record it in an ADR) is the source of truth. The Java constants are generated from it, never typed by hand. ID ranges per kind (u16): `0x0000` reserved; `0x0001` to `0x7FFF` standard; `0x8000` to `0xFEFF` experimental, refused by default policy; `0xFF00` to `0xFFFF` private use. IDs are never reused or redefined.

| ID | Kind | Name | Components | State in v0.1 |
| --- | --- | --- | --- | --- |
| W-0x0001 | Wrap | MLKEM1024-P384, base | HPKE KEM 0x0051, KDF HKDF-SHA-384 (0x0002), AEAD AES-256-GCM (0x0002) | Active, default |
| W-0x0002 | Wrap | MLKEM1024-P384, PSK | As W-0x0001, PSK mode | Active |
| W-0x0003 | Wrap | ML-KEM-1024, base | HPKE KEM 0x0042, 0x0002, 0x0002 | Active, CNSA profile |
| W-0x8001 | Wrap | Test-only suite | Your choice of a standard HPKE suite | Test builds only; withdrawn in v0.2 to rehearse the emergency path |
| C-0x0001 | Content | AES-256-GCM STREAM | Key schedule above | Active, default |
| S-0x0001 | Signature | ML-DSA-87 | FIPS 204 | Active, optional |

Confirm the KDF and AEAD pairings for KEMs 0x0051 and 0x0042 against draft-ietf-hpke-pq (latest revision) before freezing them, and record which draft revision each entry follows.

## Hard rules

- **Source-first verification.** Never trust a plausible-looking API signature for a security-critical primitive. Check the Bouncy Castle source and its test vectors before relying on any API. If `../bc-java` exists, use it.
- **No home-made constructions.** The only combiners allowed are the ones specified in draft-ietf-hpke-pq. If Bouncy Castle lacks KEM 0x0051, stop and bring me options in an ADR. Implementing the draft's exact algorithm on Bouncy Castle's ML-KEM and ECDH primitives is acceptable only if it reproduces the draft's test vectors byte for byte.
- **Fail closed, with uniform errors.** Every parse or authentication failure maps to a small set of error types that leak nothing about which check failed.
- **Hygiene.** Use constant-time comparison for MACs and tags, and zeroize keys and DEKs after use where the JVM allows.
- **Streaming.** Never release plaintext from a chunk whose tag has not verified; the final chunk must verify before the stream reports success.
- **Deterministic randomness only in tests.** Use an injectable randomness source for vector generation that production builds cannot select.
- **Dependencies.** Only Bouncy Castle (pinned exact version) and test libraries.

## Phase 0: Foundations (stop for my review at the end)

1. **Repo skeleton (monorepo):** `/spec`, `/registry`, `/vectors`, `/adr`, `/java`, `/go`, `/rust`, `/tools`, plus `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md` (DCO sign-off) and `CODEOWNERS` for `/spec` and `/registry`.
2. **`CLAUDE.md`:** the hard rules above and how to build and test, so later sessions start with them.
3. **ADRs:** one per settled decision above, plus magic bytes, registry file format, size limits, and the Java build setup (JDK 21 baseline and Gradle unless you find a reason otherwise; say why).
4. **Threat model** in `/spec`: harvest-now-decrypt-later, a classical break of 256-bit curves, erosion of lattice security margins, downgrade, stanza splicing, truncation, the pre-authentication parser as attack surface, and metadata leaked by key IDs.
5. **Library survey** (a short report):
    - Bouncy Castle 1.87 HPKE: are KEMs 0x0051 and 0x0042 supported, and is PSK mode available with them?
    - Can encapsulation be derandomized (for example via `ikmE`) for known-answer vectors?
    - Is ML-DSA-87 available?
    - Briefly: what Go and Rust offer for the same suites, so Phase 2 has no surprises.

**Gate:** ADRs written, survey done, library gaps known. Show me the survey and any decision it puts in doubt before starting Phase 1.

## Phase 1: Spec v0.1 and the Java reference library

1. **`/spec/post.md` v0.1:** byte-level wire format, key schedule with exact labels, encrypt and decrypt pseudocode, the lifecycle, and the three upgrade operations (re-wrap, header transform, re-encrypt). The spec must be precise enough for someone to build a conforming library without reading the Java code.
2. **Registry file and Java code generation.**
3. **Java library** with these public concepts:
    - **Encryptor and Decryptor:** streaming.
    - **KeyProvider:** resolves recipient public keys, unwraps with local keys (a KMS adapter can wait), and supplies PSKs.
    - **Policy:** allowed suites, minimum security class, legacy module on or off.
    - **Inspector:** reads a header without keys.
    - **Upgrader:** re-wrap only in Phase 1. Header transform and re-encrypt come in Phase 3.
4. **Vector generator** (Java) writing JSON vectors to `/vectors` in a format other languages can consume, covering:
    - **Known-answer:** every Active suite; empty, single-chunk and multi-chunk bodies.
    - **Negative:** truncated body, reordered or dropped chunks, flipped MAC bit, two stanzas sealing different DEKs, a stanza moved from another object, unknown critical extension, duplicate or trailing fields, mixed security classes, an experimental suite under default policy.
    - **Upgrade:** re-wrap from W-0x8001 to W-0x0001, and from W-0x0003 to W-0x0001.
5. **Tests and fuzzing:** JUnit tests that load every vector; a Jazzer fuzz target for the header parser.

**Gate (Phase 1 is done when all of these hold):**
- The full build and test run is green.
- Regenerating vectors with the test randomness source produces byte-identical files.
- Every negative vector fails with the expected error type.
- The fuzz target runs for at least 10 minutes with no findings.
- The spec has no TODOs on the wire format or key schedule.
- You've written a short report: what was built, deviations from this prompt and why, and open issues for Phase 2.

## How to work

- Commit in small, logical steps with clear messages. Do not push.
- When the spec is ambiguous, decide, write the ADR, and keep going. Stop and ask only for anything that would change the wire format or the security properties above.
- Keep the spec and the code in step: every format change lands in `/spec` in the same commit as the code.
