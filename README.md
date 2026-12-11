<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# post

post is a post-quantum envelope encryption format: one language-neutral
specification, one algorithm registry, one set of test vectors, and native
libraries that prove themselves by passing those vectors.

- **Spec-first.** The specification (`/spec`), the registry (`/registry`) and
  the vectors (`/vectors`) are the product. A disagreement between two
  libraries is a spec bug until proven otherwise.
- **Upgrade-first.** Every object names its format version and its algorithm
  suites. Every suite has a lifecycle (Proposed, Active, Deprecated, Retired,
  Withdrawn), and every released combination has a defined upgrade path to the
  current one.
- **Post-quantum by default.** The default wrap suite is the hybrid
  MLKEM1024-P384 KEM through HPKE; a pure ML-KEM-1024 suite serves the CNSA 2.0
  profile.
- **No new primitives.** ML-KEM, ECDH, HPKE, AES-GCM, HKDF, HMAC and ML-DSA
  come from vetted providers. post writes the format layer only.
- **No import from other formats.** post never reads JWE, CMS, age, AWS
  Encryption SDK or Tink objects.

> **Status:** pre-release (0.x). Objects written before 1.0 use
> `format_major = 0` and may not be readable by 1.0 libraries without an
> upgrade. post stays at 0.x while its default suites rest on Internet-Drafts
> ([ADR 0044](adr/0044-stay-0x-while-defaults-rest-on-drafts.md)). Do not use
> post to protect real data yet.

## Specifications we follow

The specification (`spec/post.md`, section 3) names the documents it builds
on. This table lists them with their status and the vectors we pin. It was
last checked on 2026-12-11.

| Document | Revision we follow | Status | Used for | Pinned vectors |
| --- | --- | --- | --- | --- |
| [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) | -05 (2026-07-06) | Internet-Draft, HPKE working group; expires 2027-01-07 | KEMs 0x0051 (MLKEM1024-P384), 0x0042 (ML-KEM-1024), 0x0050 (MLKEM768-P256, only in the withdrawn W-0x8001) | `hpkewg/hpke-pq@11b5b954` `test-vectors.json` |
| [draft-irtf-cfrg-concrete-hybrid-kems](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) | -03 cited; -04 (2026-07-24) is editorial for MLKEM1024-P384 | Internet-Draft, CFRG; waiting for a shepherd; expires 2027-01-07 | The MLKEM1024-P384 hybrid inside KEM 0x0051 | Through the hpke-pq vectors |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) | Published | RFC (Informational) | HPKE base and PSK modes | `cfrg/draft-irtf-cfrg-hpke@5f503c56` `test-vectors.json` (mode 1) |
| [draft-ietf-hpke-hpke](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/) (RFC 9180bis) | Not yet followed; -06 (2026-11-18) | In the RFC Editor queue, Proposed Standard | Expected to replace RFC 9180 as the HPKE reference | None yet |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | Final (2024) | NIST standard | ML-KEM inside both KEMs | Through the hpke-pq vectors |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Final (2024) | NIST standard | ML-DSA-87 signatures (S-0x0001) | `usnistgov/ACVP-Server@c719d09b` ML-DSA keyGen, sigGen, sigVer |
| [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | Final | NIST standard | SHA-384 | None |
| [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | Final (2007) | NIST standard | AES-256-GCM body chunks | `C2SP/wycheproof@e0df04e0` `aes_gcm_test.json` |
| [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | Published | RFC | HKDF-SHA-384 | `C2SP/wycheproof@e0df04e0` `hkdf_sha384_test.json` |
| [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) | Published | RFC | HMAC-SHA-384 header MAC | `C2SP/wycheproof@e0df04e0` `hmac_sha384_test.json` |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) | Published | RFC | JWK and JWK Set key distribution | None |
| [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) | Published | RFC | The `AKP` key type and the `ML-DSA-87` JWK algorithm | None |

`reports/phase0-evidence/run.sh` downloads the pinned vectors and checks their
SHA-256 sums. `tools/provider-vectors/extract.py` turns them into the provider
conformance vectors that every library tests against.

## Upstream checks

No CI job tracks the documents above. Do these checks by hand at least once a
month, before every release and before any 1.0 decision. Record the result in
the "last checked" date above.

1. **draft-ietf-hpke-pq:** on its datatracker page, check for a new revision,
   a working group last call, IESG submission or an RFC number. On
   [hpkewg/hpke-pq](https://github.com/hpkewg/hpke-pq), check whether
   `test-vectors.json` has changed since `11b5b954`. If it has, run
   `reports/phase0-evidence/run.sh` against the new file. Look for changes to
   KEMs 0x0051 and 0x0042. A behaviour change means new suite IDs, never a
   redefined one (spec section 3).
2. **hpke-pq PSK vectors:** pull request
   [#63](https://github.com/hpkewg/hpke-pq/pull/63) adds PSK-mode vectors for
   every KEM. Once it merges, add the MLKEM1024-P384 PSK vectors to the
   provider conformance data. They check W-0x0002 directly, where today we
   rely on RFC 9180's classical PSK vectors.
3. **draft-irtf-cfrg-concrete-hybrid-kems:** check for a revision after -04.
   On [its repository](https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems),
   check for changes to the MLKEM1024-P384 construction.
4. **RFC 9180bis (draft-ietf-hpke-hpke):** when it gets an RFC number, compare
   its base and PSK modes with RFC 9180. Then decide in an ADR whether the
   spec cites the new RFC. A behaviour change would also need new suite IDs.
5. **NIST:** check for revisions or errata to FIPS 203, FIPS 204, FIPS 180-4
   and SP 800-38D, and for new ML-DSA ACVP vectors.
6. **1.0 decision:** once draft-ietf-hpke-pq and
   draft-irtf-cfrg-concrete-hybrid-kems are published as RFCs, revisit the
   freeze (ADR 0044).

Provider versions are not on this list. Bouncy Castle and the Rust `hpke` and
RustCrypto crates are pinned (ADR 0022, ADR 0034), and Dependabot proposes
updates to them. Go uses its standard library (ADR 0033), so it follows the Go
release. The provider conformance tests check every update, and a Bouncy
Castle update also fails `ProviderPinTest` until it has been reviewed.

## Repository layout

| Path        | Contents |
| ----------- | -------- |
| `/spec`     | The specification and the threat model |
| `/registry` | The machine-readable algorithm registry and its code generators |
| `/vectors`  | Shared test vectors (known-answer, negative, upgrade) |
| `/adr`      | Architecture decision records |
| `/java`     | Java reference library (Gradle) |
| `/go`       | Go library, module `github.com/codeheadsystems/post/go` (ADR 0033) |
| `/rust`     | Rust library, crate `post-envelope` (ADR 0034) |
| `/tools`    | The cross-language interop matrix, provider-vector extraction; later the CLI and upgrade runner |
| `/reports`  | Phase reports and survey evidence |
| `/docs`     | The planning documents and the original agent prompt (historical) |

## Building

See [`CLAUDE.md`](CLAUDE.md#build-and-test) for build and test commands, and
[`CONTRIBUTING.md`](CONTRIBUTING.md) before sending a change.
[`RELEASING.md`](RELEASING.md) describes releases (ADR 0051): Maven Central
(`com.codeheadsystems:post`), crates.io (`post-envelope`, `post-cli`), the Go
module tag and the `post` binaries, with attestations and SBOMs; the
[`CHANGELOG.md`](CHANGELOG.md) lists what each release contains.

## License

MIT for code, specification, registry and vectors. See [`LICENSE`](LICENSE).
