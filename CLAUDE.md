<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# CLAUDE.md

Guidance for AI agents (and humans) working in this repository. Read this,
`README.md` and the ADR index in `adr/README.md` before changing anything.

## What post is

post is an MIT-licensed post-quantum envelope encryption format with one
language-neutral specification and native libraries per language. The
specification (`/spec`), the algorithm registry (`/registry`) and the test
vectors (`/vectors`) are the product; each library proves itself by passing
the shared vectors. Java is the reference implementation; Go and Rust follow
(tier 1); Python, TypeScript and .NET come after 1.0 (tier 2).

- Upgrade-first: every object names its format version and suites; every suite
  has a lifecycle (Proposed, Active, Deprecated, Retired, Withdrawn); every
  released combination has an upgrade path to the current one.
- No import from other formats (JWE, CMS, age, AWS Encryption SDK, Tink).
- No new primitives: ML-KEM, ECDH, HPKE, AES-GCM, HKDF, HMAC and ML-DSA come
  from vetted providers (Bouncy Castle in Java). post writes the format layer
  only.

Settled decisions are recorded as ADRs in `/adr`. Do not reopen an accepted
ADR; propose a superseding one instead.

## Hard rules

- **Source-first verification.** Never trust a plausible-looking API signature
  for a security-critical primitive. Check the provider's source and its test
  vectors before relying on any API. If `../bc-java` exists, use it, but check
  that it matches the pinned version (it may be older); the pinned release's
  `-sources.jar` is the authority.
- **No home-made constructions.** The only combiners allowed are the ones
  specified in draft-ietf-hpke-pq. Implementing a draft's exact algorithm on a
  provider's primitives is acceptable only if it reproduces the draft's test
  vectors byte for byte.
- **Fail closed, with uniform errors.** Every parse or authentication failure
  maps to a small set of error types that leak nothing about which check
  failed.
- **Hygiene.** Use constant-time comparison for MACs and tags, and zeroize keys
  and DEKs after use where the JVM allows.
- **Streaming.** Never release plaintext from a chunk whose tag has not
  verified; the final chunk must verify before the stream reports success.
  Verify the header MAC before any plaintext leaves the library.
- **Deterministic randomness only in tests.** Use an injectable randomness
  source for vector generation that production builds cannot select (see
  ADR 0023).
- **Dependencies.** Only Bouncy Castle (pinned exact version) and test
  libraries.
- **The parser is strict.** Reject duplicate fields, trailing bytes,
  non-minimal or inconsistent lengths, unknown versions, unknown suites,
  unknown critical extensions, and anything over a documented size limit.
  Ignore unknown non-critical extensions but keep their bytes on re-wrap.
- **MACs and signatures cover raw bytes as read.** Never re-encode a header to
  verify it.
- **Registry is the source of truth.** Language constants are generated from
  `registry/`, never typed by hand. IDs are never reused or redefined.

## How to work

- Commit in small, logical steps with clear messages. Do not push.
- Keep the spec and the code in step: every format change lands in `/spec` in
  the same commit as the code.
- When the spec is ambiguous, decide, write an ADR, and keep going. Stop and
  ask before changing the wire format or the security properties.
- Every file gets SPDX headers (`SPDX-FileCopyrightText: 2026 The post
  authors`, `SPDX-License-Identifier: MIT`); JSON and binary files are covered
  by `REUSE.toml`.
- Contributions require DCO sign-off (see `CONTRIBUTING.md`). Agents must not
  add a `Signed-off-by` trailer on a human's behalf; the human signs off.

## Build and test

Requirements: a JDK 21 or newer on the machine (Gradle's toolchain support
compiles for Java 21 and runs tests on a JDK 21 toolchain), and network access
to Maven Central the first time. Everything else comes from the Gradle wrapper.

```sh
cd java
./gradlew build            # compile, run all tests, check dependency hashes
./gradlew test             # tests only
./gradlew test --tests 'com.codeheadsystems.post.*'   # a subset
```

Dependency versions live in `java/gradle/libs.versions.toml`; their SHA-256
checksums are pinned in `java/gradle/verification-metadata.xml`. After changing
a version, refresh the checksums and review the diff:

```sh
cd java
./gradlew --write-verification-metadata sha256 help
```

Phase 1 adds these tasks (documented here once they exist): registry code
generation, vector generation (`/vectors`, byte-identical on regeneration),
and the Jazzer fuzz target for the header parser.

Go (`/go`) and Rust (`/rust`) builds arrive in Phase 2.

## Repository map

| Path        | Contents |
| ----------- | -------- |
| `spec/`     | `post.md` (from Phase 1), `threat-model.md` |
| `registry/` | registry JSON, its schema, per-language generators |
| `vectors/`  | JSON vectors consumed by every library |
| `adr/`      | decision records; index in `adr/README.md` |
| `java/`     | Gradle build for the Java reference library |
| `go/`, `rust/`, `tools/` | later phases |
| `reports/`  | phase reports and survey evidence |
| `docs/`     | planning documents and the original prompt (`prompt.md`); historical, not maintained |

## Pinned external references

- HPKE: RFC 9180; post-quantum KEMs: draft-ietf-hpke-pq-05 (July 2026), which
  uses the hybrids of draft-irtf-cfrg-concrete-hybrid-kems (-03 cited; -04 is
  editorial for MLKEM1024-P384). Test vectors:
  `https://github.com/hpkewg/hpke-pq/blob/main/test-vectors.json`.
- ML-DSA: FIPS 204 (NIST ACVP vectors).
- Java provider: Bouncy Castle `bcprov-jdk18on` 1.87 (see ADR 0022).
