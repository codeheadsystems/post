# Multi-Language PQC Envelope: Project Plan

Dec 5, 2026 · @Ned Wolpert

## Summary

We will build post, an MIT-licensed post-quantum envelope encryption format with one language-neutral specification and native libraries in several languages. The specification, the algorithm registry and the test vectors are the product; each library proves itself by passing the shared vectors.

The format is upgrade-first. Every object names its format version and its algorithm suites, every suite moves through a published lifecycle, and every released combination has a defined path to the current one. It does not import or convert objects from other envelope systems.

The cryptographic defaults come from Doc: hybrid ML-KEM-1024 + P-384 through HPKE, a fresh DEK per object, committing chunked AES-256-GCM, an optional PSK layer, and fail-closed parsing.

## Goals and non-goals

The system succeeds when an object written by any conforming library decrypts in every other, and when any object ever written by a released version can be brought to the current algorithms by a defined, tooled operation.

### Goals

- **Interoperable:** byte-compatible objects across every supported language.
- **Post-quantum by default:** no classical-only path for new objects.
- **Agile:** adding an algorithm is a registry entry and a spec release, not a format change.
- **Upgradeable:** every released format version and suite has a documented upgrade path to the current defaults, with tooling in every tier 1 language.
- **Specified:** a full design doc precise enough to write an independent implementation from it alone.
- **Open:** code, specification, registry and vectors under the MIT license.

### Non-goals

- **Importing other formats:** no conversion from JWE, CMS, age, AWS Encryption SDK, Tink or similar. Users decrypt with the old system and encrypt fresh here.
- **Exporting to other formats in v1:** CMS or JWE renderings (suggested in Rev. 2) are deferred; see decisions.
- **New primitives:** libraries call vetted providers; the project writes no ML-KEM, ECDH or AES code.
- **Running key infrastructure:** no KMS or key directory; libraries define a key-provider interface that KMS, HSM or local keys plug into.
- **Other jobs:** transport security, searchable or deterministic encryption, and access control.

## Design principles

Ten rules govern every later decision; the first four are about agility and upgrades, the rest carry Rev. 2's cryptographic rules.

1. **Spec and vectors are the source of truth.** Code conforms to them; a disagreement between two libraries is a spec bug until proven otherwise.
2. **Objects describe themselves.** Format version, content suite and each recipient's wrap suite are on the wire and covered by the header MAC.
3. **Two version axes.** The format version changes structure and changes rarely; suite IDs change algorithms and change as often as cryptanalysis requires.
4. **Writers emit one thing, readers accept a window.** A writer produces only Active suites; a reader accepts what its policy allows; the upgrade tool reads everything ever released.
5. **Upgrades are explicit.** No library silently rewrites an object on read; re-wrap and re-encrypt are separate, audited operations.
6. **Fail closed.** An unknown format version, suite or critical extension is a hard error, never a best-effort parse.
7. **One DEK per object, one encapsulation per recipient.** Never reuse shared secrets or DEKs across objects.
8. **No weak recipients.** Every recipient stanza in an object meets the same security class; one classical recipient would undo the rest.
9. **Commit, then release.** The header MAC commits to the DEK and is verified before any plaintext leaves the library.
10. **No home-made constructions.** Only IETF- or NIST-specified KEMs and combiners; anything new goes through external review first.

## System architecture

The specification and registry feed one conformance suite, and every language library must pass it before release.

&#91;embedded content: system architecture · spec, vectors, libraries, providers\]

Libraries never implement primitives; they call crypto providers and reach keys only through the key-provider interface, which keeps KMS and HSM choices out of the format.

## Format and versioning model

The body is bound to the DEK and the content header, not to the recipient stanzas, so re-wrapping never touches the body. A header MAC keyed from the DEK covers every header byte, including the stanzas, which keeps stanzas tamper-evident and commits the object to one DEK. This follows age's header-MAC design and replaces Rev. 2's "full header as AAD" rule, which would force a body rewrite on every key rotation.

### Object layout (proposed)

```text
preamble        magic (4 bytes) | format_major (u16)
content_header  content_suite_id (u16) | object_id (32 random bytes)
                | chunk_size_exp (u8) | extensions[] (type u16, critical bit, length, value)
recipients[]    wrap_suite_id (u16) | key_id (length-prefixed)
                | enc (KEM ciphertext) | sealed_dek (HPKE ciphertext)
header_mac      HMAC-SHA-384(K_hdr, preamble .. recipients)
signature?      sig_suite_id (u16) | signer_key_id | signature over preamble .. header_mac
body            chunk_0 .. chunk_n, AES-256-GCM, nonce = chunk counter || last-chunk flag
```

### Key schedule (proposed)

- **DEK:** 32 random bytes per object.
- **Stanza seal:** HPKE with `info = label || SHA-384(preamble || content_header)` and `aad = key_id`, so a stanza cannot be moved to another object.
- **K\_hdr:** HKDF-SHA-384(DEK, salt = object\_id, info = "header").
- **K\_body:** HKDF-SHA-384(DEK, salt = object\_id, info = "body" || content\_suite\_id).
- **Chunk AAD:** SHA-384(preamble || content\_header).

The MAC and signature cover raw header bytes as read, so no library needs canonical re-encoding to verify.

### What changes how

The wire carries only `format_major`. Everything smaller is signalled by suite IDs and extensions, so most evolution needs no format bump.

| Change | Example | Ships as | Older readers |
| --- | --- | --- | --- |
| New wrap suite | ML-KEM-1024 + HQC hybrid | Registry entry, spec minor release | Reject stanzas using it; older objects unaffected |
| New content suite | A committing CTR + HMAC suite | Registry entry, spec minor release | Reject objects using it |
| New optional field | Content-type metadata | Non-critical extension | Ignore it; still covered by the MAC |
| New required behaviour | Mandatory PSK binding | Critical extension | Reject |
| Structural change | New chunk framing | `format_major` bump | Reject; the upgrade tool converts |

The specification has its own semantic version (1.0, 1.1, …). Each library declares the spec version and registry snapshot it implements.

## Upgrade and migration model

Every upgrade is one of three explicit operations, chosen by what changed. Migration only ever runs between versions and suites defined by this specification.

| Operation | Use it when | Rewrites | Needs |
| --- | --- | --- | --- |
| Re-wrap | Rotating recipient keys, changing wrap suite, adding or removing recipients | Recipient stanzas, header MAC, signature | Access to one existing recipient key (or its KMS) and the new recipients' public keys; body untouched |
| Header transform | A `format_major` change that keeps body framing | Preamble, content header, header MAC | The DEK; body untouched |
| Re-encrypt | Content suite change, suspected DEK exposure, new body framing | Everything, with a new DEK and object\_id | A full streaming read and write of the content |

### Suite and format lifecycle

| State | Writers | Readers (default policy) | Upgrade tool |
| --- | --- | --- | --- |
| Proposed | Test builds only | Refuse | Refuse |
| Active | Yes | Accept | Source and target |
| Deprecated | Refuse by default | Accept with a warning | Source |
| Retired | No | Refuse unless the legacy module is loaded | Source |
| Withdrawn (broken) | No | Refuse | Source, flagged for priority upgrade |

### Rules

- **Compatibility promise:** the upgrade tool can read every format version and suite ever released. Retired and withdrawn decryption code lives in a separate legacy module that normal readers do not load.
- **Deprecation window:** a suite stays Deprecated for at least 2 minor releases and 12 months before Retired.
- **Emergency path:** a patch release can move an Active suite straight to Withdrawn; the registry records the reason and the advisory.
- **Rollout order (expand, then contract):** ship readers that accept the new suite, switch writers, run the upgrade job, then deprecate the old suite.
- **Reader policy:** callers set allowed suites and a minimum security class; the default is Active plus Deprecated.
- **Partial hybrid breaks:** if one half of MLKEM1024-P384 fails, objects stay protected by the other half (and by the PSK where used), so re-wrap is urgent but not an outage.

### Upgrade runner

- Idempotent per object\_id and target suite; resumable after a crash.
- Dry-run mode that reports counts by source suite and format version.
- Verify before replacing: decrypt the new object and compare a content digest before the old one is deleted.
- Append-only audit log of object\_id, source, target, time and operator.
- Each spec release ships upgrade vectors: an old object, its keys and the expected new object under fixed randomness.

### Rehearsal from the first build

v0.1 ships two Active wrap suites and one test-only suite that v0.2 withdraws, so re-wrap and the emergency path run in CI before 1.0. Quarterly upgrade drills (from Rev. 2) continue after release.

Re-wrap does not protect copies already taken (backups, replicas, breaches); those keep their old stanzas, as Rev. 2 notes.

## Algorithm registry

One machine-readable registry file in the spec repo is the source of truth for every ID; each language generates its constants from it, so no library hand-types an identifier.

Each entry records: ID, kind (wrap, content, signature, extension), name, component IDs (HPKE KEM, KDF, AEAD, mode), security class, lifecycle state with dates, the spec and draft versions it follows, minimum library versions, and vector paths.

**ID ranges (u16, per kind):** `0x0000` reserved; `0x0001`–`0x7FFF` standard; `0x8000`–`0xFEFF` experimental, refused by default policy; `0xFF00`–`0xFFFF` private use. IDs are never reused or redefined; if a draft changes behaviour on its way to RFC, the final version gets a new ID.

### Initial entries (proposed)

| ID | Kind | Name | Components | State at 1.0 |
| --- | --- | --- | --- | --- |
| W-0x0001 | Wrap | MLKEM1024-P384, base | HPKE KEM 0x0051, KDF HKDF-SHA-384 (0x0002), AEAD AES-256-GCM (0x0002), base mode | Active, default |
| W-0x0002 | Wrap | MLKEM1024-P384, PSK | As W-0x0001, PSK mode, PSK from the key provider | Active |
| W-0x0003 | Wrap | ML-KEM-1024, base | HPKE KEM 0x0042, 0x0002, 0x0002, base mode | Active, CNSA 2.0 profile |
| W-reserved | Wrap | ML-KEM-1024 + non-lattice KEM | HQC, FrodoKEM or Classic McEliece; reviewed combiner | Proposed |
| C-0x0001 | Content | AES-256-GCM STREAM | HKDF-SHA-384 key schedule, AES-256-GCM chunks, HMAC-SHA-384 header MAC, 64 KiB default chunk | Active, default |
| C-reserved | Content | Second committing AEAD | For example CTR + HMAC | Proposed |
| S-0x0001 | Signature | ML-DSA-87 | FIPS 204 | Active, optional feature |
| S-reserved | Signature | ML-DSA-87 + ECDSA-P384 composite; SLH-DSA | IETF composite draft; FIPS 205 | Proposed |

Confirm the KDF and AEAD pairing for KEMs 0x0051 and 0x0042 against draft-ietf-hpke-pq before freezing W-0x0001 to W-0x0003.

### Adding an algorithm

1. Write an ADR: the threat it answers, the primitives, their standards status.
2. Add a registry entry in Proposed state with an experimental ID.
3. Implement it in Java and one other tier 1 language behind an experimental flag.
4. Add vectors: known-answer, negative, and an upgrade from the current default.
5. Get external review for any new combiner or construction (not needed for a standard HPKE suite).
6. Assign a standard ID and mark it Active in a spec minor release.

Retiring an algorithm runs the same way in reverse: ADR, Deprecated, the window, then Retired.

## Language strategy and conformance

Build a native library per language over one shared conformance suite, with Java as the reference. The format layer is small (parser, key schedule, chunking, policy), the heavy primitives come from each platform, and native code keeps platform FIPS paths such as JCA providers open. The cost is several parsers that could drift; the vectors, the interop matrix and fuzzing exist to stop that.

A Rust core with bindings (and a WASM build) is the fallback for a language whose platform lacks post-quantum HPKE.

| Language | Tier | Likely crypto backend | Verify in Phase 0 |
| --- | --- | --- | --- |
| Java | 1, reference | Bouncy Castle 1.87 HPKE, JCA; bc-fips later | KEM 0x0051 in Bouncy Castle HPKE (unconfirmed in Rev. 2) |
| Go | 1 | Standard library ML-KEM and ECDH | Where post-quantum HPKE suites live (standard library or a third-party module) |
| Rust | 1 | RustCrypto or aws-lc-rs | Maturity of a post-quantum HPKE crate |
| Python | 2 | pyca/cryptography, or bindings to the Rust core | ML-KEM and HPKE availability |
| TypeScript | 2 | Node crypto, or WASM build of the Rust core | Browser support |
| C# / .NET | 2 | .NET ML-KEM APIs or bc-csharp | HPKE with ML-KEM suites |

### One API shape everywhere

The same five concepts appear in every library, named as close to each other as the language idiom allows:

- **Encryptor / Decryptor:** streaming, never releasing unverified plaintext.
- **KeyProvider:** resolves recipient public keys, unwraps through KMS, HSM or local keys, and supplies PSKs.
- **Policy:** allowed suites, minimum security class, legacy module on or off.
- **Upgrader:** re-wrap, header transform and re-encrypt.
- **Inspector:** reads a header without keys, for inventory and dry runs.

### Conformance

- **Known-answer vectors** with fixed randomness, wherever a library exposes derandomized encapsulation.
- **Decrypt-only vectors** where it does not, plus cross-language round trips.
- **Negative vectors:** truncation, reordered or dropped chunks, a flipped MAC bit, two stanzas with different DEKs, a stanza moved from another object, an unknown critical extension, mixed security classes, a Deprecated suite under strict policy.
- **Upgrade vectors** for every supported source suite and format version.
- **Interop matrix in CI:** every library encrypts a corpus; every other library decrypts it.
- **Fuzzing** of every parser (Jazzer for Java, Go native fuzzing, cargo-fuzz for Rust).

## Design doc outline

The full design doc is written alongside Phase 1 and published at 1.0; it must let someone build a conforming library without reading ours.

1. **Introduction and threat model:** harvest-now-decrypt-later, the 256-bit ECC reading of the NSA advisory, lattice margin erosion, what is out of scope.
2. **Terminology and notation:** DEK, recipient, stanza, suite, security class; byte and struct notation.
3. **Cryptographic dependencies:** FIPS 203, RFC 9180 and draft-ietf-hpke-pq, HKDF (RFC 5869), AES-GCM (SP 800-38D), FIPS 204.
4. **Object model:** content header, recipients, header MAC, signature, body.
5. **Wire format:** byte-level layout of every field, limits and maximum sizes.
6. **Key schedule:** every derivation with its exact label.
7. **Encryption and decryption:** step-by-step pseudocode, including streaming and error rules.
8. **Recipient keys:** public key encodings, key IDs, mapping to JWK for the JWKS server.
9. **Key-provider interface:** KMS, HSM and local keys; PSK sourcing.
10. **Sender authentication:** optional signatures and what re-wrap does to them.
11. **Algorithm registry and agility:** ID ranges, entry fields, add and retire process.
12. **Versioning, upgrade and migration:** the three operations, lifecycle, emergency path, upgrade runner, residual risk.
13. **Security considerations:** downgrade, stanza splicing, key commitment, nonce use, truncation, metadata leaked by key IDs, deletion of old copies.
14. **Implementation requirements:** constant-time comparison, zeroization, no release of unverified plaintext, uniform errors.
15. **Conformance:** vector formats, interop matrix, how a new library claims conformance.
16. **Appendices:** rationale (including P-384 over P-521 from Rev. 2), a worked example with every intermediate value, change log.

## Repository, licensing and governance

Start as one monorepo under the codeheadsystems GitHub organization, so one CI run can test every library against every other; publish each library to its own ecosystem.

```text
/spec        specification and design doc
/registry    registry file and code generators
/vectors     test vectors and the generator
/adr         architecture decision records
/java  /go  /rust
/tools       CLI and upgrade runner
```

- **License:** MIT for code, specification, registry and vectors, with SPDX headers in every file. MIT carries no explicit patent grant; many Rust projects dual-license MIT OR Apache-2.0 for that reason (noted in decisions).
- **Dependencies:** check each backend's license against MIT before adoption; Bouncy Castle ships under an MIT-style license.
- **Contributions:** DCO sign-off; CODEOWNERS review on `/spec` and `/registry`; an ADR for every registry change.
- **Security process:** SECURITY.md, private vulnerability reporting, GitHub security advisories, and a registry note when a suite is withdrawn.
- **Releases:** SemVer for each library and a separate version for the spec; signed release artifacts and an SBOM per package.

## Roadmap

Six phases, each closed by a gate; the upgrade drill (Phase 3) must pass before the format is frozen at 1.0.

&#91;embedded content: roadmap · 6 phases, 5 gates\]

Durations are not set yet; sizing each phase is part of Phase 0.

## Alternative: adopt Tink

Recommendation: build this format and borrow three of Tink's practices. Adopting Tink becomes the better call if multi-recipient post-quantum objects and Rust or TypeScript libraries turn out not to be requirements.

| Criterion | This plan | Tink (December 2026) |
| --- | --- | --- |
| Algorithm named in the ciphertext | Yes: format version and suite IDs, covered by the header MAC | No: a 5-byte unauthenticated prefix (version + key ID); the algorithm lives in the keyset |
| Upgrading stored objects | Re-wrap, header transform and re-encrypt, with a resumable runner | Keyset rotation (new primary, old keys kept to decrypt); re-encrypting stored data is left to the caller |
| Recipients per object | Several, each with its own stanza | One: the KMS envelope wraps the DEK under one KEK; HPKE output seals to one public key |
| Default post-quantum suite | MLKEM1024-P384 hybrid; pure ML-KEM-1024 for CNSA | X-Wing HPKE (ML-KEM-768 + X25519) seen in Java; a new ML-KEM KEM API is under development |
| Languages | Java, Go, Rust; then Python, TypeScript, .NET | Java, C++, Go, Python, Objective-C |
| Adding an algorithm | Our registry and ADR process | Google's roadmap, or custom key managers during a registry redesign |
| Maturity and review | New; external review required before 1.0 | Years of production use and review |
| Maintenance | Ours, in every language | Google's |
| KMS integrations | A key-provider interface we write | AWS and Google Cloud KMS extensions ship today |
| License | MIT | Apache-2.0, with an explicit patent grant |

### What we take from Tink

- **Keyset model for recipient keys:** one primary key, older keys kept for decryption only, a key ID on every output.
- **Cross-language testing discipline:** shared vectors and Wycheproof-style negative cases in every language.
- **Misuse-resistant API:** no raw nonces or keys in the public surface; one safe default per operation.

### A middle path

Keep this format and call Tink as a crypto provider where it exposes what the format needs, most likely in Go and Python. In Java, Bouncy Castle's direct HPKE access fits better. Whether Tink's HPKE exposes PSK mode and a separate AAD is a Phase 0 check.

Sources: [Tink wire format](https://developers.google.com/tink/wire-format), [Tink roadmap](https://developers.google.com/tink/roadmap), [Tink Java releases](https://github.com/tink-crypto/tink-java/releases), [Tink release notes index](https://developers.google.com/tink/release-notes). Tink Go's post-quantum status was not verified (release page unavailable on December 5, 2026).

## Decisions and risks

All 16 decisions are settled; the first three shape every later phase.

| # | Decision | Options | Recommendation | Status |
| --- | --- | --- | --- | --- |
| 1 | Header encoding | Custom length-prefixed binary; deterministic CBOR; protobuf | Custom binary: small, identical in every language, MAC over raw bytes | Decided |
| 2 | Implementation model | Native per language; Rust core with bindings | Native, Rust core as fallback | Decided |
| 3 | Tier 1 languages | Java, Go, Rust; another set | Java, Go, Rust | Decided |
| 4 | Project and format name | Any short name | post (all lower case) | Decided |
| 5 | Code license | MIT; MIT OR Apache-2.0 for a patent grant | MIT, as stated | Decided |
| 6 | Classical half of default hybrid | P-384; P-521; X25519 | P-384 | Decided |
| 7 | X-Wing suite | Include; omit | Omit: no interop goal, and X25519 is implicated under the ECC reading | Decided |
| 8 | CNSA 2.0 profile in v1 | Ship pure ML-KEM-1024; defer | Ship as W-0x0003 | Decided |
| 9 | PSK suite in v1 | Yes; later | Yes, as W-0x0002 | Decided |
| 10 | Sender signatures in v1 | Optional ML-DSA-87; defer | Optional ML-DSA-87; composite later | Decided |
| 11 | Chunk size | Fixed; per-object from a set | Per-object exponent, 64 KiB default | Decided |
| 12 | Deprecation window | Length in releases and months | At least 2 minor releases and 12 months, emergencies excepted | Decided |
| 13 | Recipient key encoding and IDs | Raw key + hash ID; JWK; X.509 | Raw key with a thumbprint-style ID; JWK mapping for the JWKS server | Decided |
| 14 | FIPS-only mode | Library setting; none in v1 | Java setting backed by bc-fips once it covers ML-KEM | Decided |
| 15 | CMS or JWE export | v1; later; never | Later, export only | Decided |
| 16 | Specification license | MIT; CC-BY-4.0 | MIT, one license for everything | Decided |

### Project risks

| Risk | Mitigation |
| --- | --- |
| draft-ietf-hpke-pq changes before it becomes an RFC | Record the draft version per registry entry; a behaviour change gets a new ID |
| A tier 1 language lacks KEM 0x0051 | Use W-0x0003 there temporarily, or the Rust core; never a home-made combiner |
| Libraries drift apart | Vectors, the CI interop matrix and fuzzing gate every release |
| An upgrade run destroys data | Dry run, verify before replace, keep old objects until verified, audit log |
| Too many languages for the maintainers | Tiers; tier 2 starts only after 1.0 |
| New cryptanalysis lands mid-project | Registry lifecycle and the emergency drill, rehearsed before 1.0 |
| Key IDs reveal who can read an object | Cover in security considerations; consider an anonymous-recipient extension |

## Sources

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
- [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)
- [IANA HPKE registry](https://www.iana.org/assignments/hpke)
- [age v1 specification (header MAC design)](https://github.com/C2SP/C2SP/blob/main/age.md)
- [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
