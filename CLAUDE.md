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
- **Dependencies.** Java: only Bouncy Castle (pinned exact version) and test
  libraries. Go: the standard library only (ADR 0033). Rust: `hpke` and the
  RustCrypto crates of ADR 0034, pinned with `=`. Every dependency tree is
  permissively licensed, never copyleft (ADR 0037). New dependencies need an
  ADR.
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
<!-- REUSE-IgnoreStart -->
- Every file gets SPDX headers (`SPDX-FileCopyrightText: 2026 The post
  authors`, `SPDX-License-Identifier: MIT`); JSON and binary files are covered
  by `REUSE.toml`. Check with `uvx --from 'reuse==6.3.0' reuse lint`.
<!-- REUSE-IgnoreEnd -->
- Contributions require DCO sign-off (see `CONTRIBUTING.md`). Agents must not
  add a `Signed-off-by` trailer on a human's behalf; the human signs off.

## Build and test

Requirements: a JDK 21 or newer on the machine (Gradle's toolchain support
compiles for Java 21 and runs tests on a JDK 21 toolchain), and network access
to Maven Central the first time. Everything else comes from the Gradle wrapper.

```sh
cd java
./gradlew build                     # generate registry code, compile, all tests, jar checks
./gradlew :post:test                # tests only (vectors, provider conformance, round trips)
./gradlew :post:test --tests 'com.codeheadsystems.post.VectorTest'   # a subset
./gradlew :post:generateVectors     # rewrite ../vectors and the fuzz seeds (must be byte-identical)
./gradlew :post:fuzz -PfuzzSeconds=600   # Jazzer on the header parser
./gradlew :post:fuzz -PfuzzTarget=BodyFuzzTarget -PfuzzSeconds=180   # body reader
./gradlew :post:fuzz -PfuzzTarget=JwkFuzzTarget -PfuzzSeconds=600   # JWK and JWK Set reader
```

- Registry constants (`WrapSuite`, `ContentSuite`, `SignatureSuite`, ...) are
  generated from `registry/post-registry.json` by `:post:generateRegistry`
  into `java/post/build/generated`. Edit the registry, never the output.
- `VectorsUpToDateTest` fails if the committed vectors differ from a fresh
  generation. After an intended format change, run `generateVectors` and
  commit the vectors with the spec and code change.
- Fuzz findings are written to `java/post/build/fuzz` as reproducers.

Dependency versions live in `java/gradle/libs.versions.toml`. Gradle verifies
every artifact it downloads (ADR 0038), including what an IDE sync downloads
and a plain build never does (sources and javadoc jars, Gradle's source
distribution, the Kotlin sources for the `.kts` scripts):

- **Signatures:** `java/gradle/verification-metadata.xml` trusts one key per
  publisher, for that publisher's group only, with no version. The public
  keys are in `java/gradle/verification-keyring.keys`; key servers are
  disabled, so builds use only that file.
- **Checksums:** the current versions are also pinned by SHA-256.

A routine version bump (by hand or by Dependabot) from a publisher whose key
is already trusted needs no metadata change. To record the new version's
checksums too, run the refresh below and review the diff.

A new dependency, a new publisher or a rotated key fails verification
("signed with key X ... isn't in your trusted keys" or "wasn't found"). Never
trust a key because a build asks for it:

1. Get the key (for example from `https://keyserver.ubuntu.com`) and check
   its full fingerprint against the publisher's own site where it is
   published, and that the same key signed the publisher's earlier releases.
2. Run the refresh with `--export-keys` (it may add the key to the keyring,
   or mark it ignored if no key server answers; then append the key to the
   keyring by hand, as Gradle's docs describe).
3. Trust the key for the publisher's group only, with `origin` and `reason`
   attributes saying what was checked, and review the whole diff.

```sh
cd java
./gradlew --write-verification-metadata pgp,sha256 --export-keys --no-configuration-cache \
    -I gradle/ide-artifacts.gradle build :post:compileFuzzJava resolveIdeArtifacts
# Then check that a build and an IDE sync pass verification:
./gradlew --no-configuration-cache -I gradle/ide-artifacts.gradle build resolveIdeArtifacts
```

Never regenerate metadata to get past "Incorrect checksum" or "signature
didn't match": find out why the bytes changed.

CI sets `POST_MAVEN_MIRROR` so Gradle reads Google's Maven Central mirror first
(`java/settings.gradle.kts`): Maven Central answers shared runner addresses
with HTTP 429. Verification makes the mirror safe; it can only serve the
bytes the publishers signed.

Dependabot (`.github/dependabot.yml`) proposes weekly updates for Gradle, Cargo
and GitHub Actions after a 7-day cooldown. A Bouncy Castle update fails
`ProviderPinTest` on purpose (ADR 0022): review the provider conformance
results and the vectors, then update the pin in the same pull request.

The provider conformance vectors in `tools/provider-vectors/data`, shared by
every library's provider conformance tests, come from
`tools/provider-vectors/extract.py` run over the inputs that
`reports/phase0-evidence/run.sh` downloads and checks.

### Go

Go (`/go`, ADR 0033): Go 1.27 or newer, no other dependencies.

```sh
cd go
gofmt -l .                # must print nothing
go vet ./...
go vet -tags post_unstable_format_1 ./...
go test ./...             # vectors, provider conformance, round trips, fuzz seeds
go test -tags post_unstable_format_1 ./...   # with the format 1 preview switch (ADR 0045)
go generate ./...         # after a registry change: rewrites registry_gen.go (commit it)
go test -run '^$' -fuzz '^FuzzHeaderParser$' -fuzztime 10m -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzBodyReader$' -fuzztime 3m -fuzzminimizetime 1s .
go test -run '^$' -fuzz '^FuzzOpenPSK$' -fuzztime 3m -fuzzminimizetime 1s ./internal/hpkepsk
go test -run '^$' -fuzz '^FuzzJWK$' -fuzztime 10m -fuzzminimizetime 1s .
```

The `post_unstable_format_1` build tag is Go's counterpart of Rust's
`unstable-format-1` feature (ADR 0045): only builds with it can write format 1,
so the interop tool (`internal/cmd/post-interop`) is built with it by
`tools/interop/run.py` and the drill, and a default build refuses format 1
targets.

### Rust

Rust (`/rust`, ADR 0034): Rust 1.88 or newer; fuzzing needs a nightly
toolchain and cargo-fuzz.

```sh
cd rust
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked             # vectors (rebuilt byte for byte), provider conformance, registry drift, API tests
cargo run -p post-registry-gen  # after a registry change: rewrites post-envelope/src/registry.rs (commit it)
cargo test --locked -p post-cli --features unstable-format-1   # the post runner's format 1 paths
cargo build --release --locked -p post-cli --features unstable-format-1   # post, as the drill uses it
mkdir -p fuzz/corpus/header_parser
cargo +nightly fuzz run -O header_parser fuzz/corpus/header_parser ../java/post/src/fuzz/seeds -- -max_total_time=600
cargo +nightly fuzz run -O -s none body_reader -- -max_total_time=180
```

Every dependency is pinned with `=` and `Cargo.lock` is committed. After a
dependency change, run `tools/check-licenses.py` (ADR 0037; CI runs it too).
CI also checks both lockfiles against the RustSec advisory database with
cargo-audit 0.23.0 (ADR 0046; `.github/workflows/advisories.yml`):

```sh
cargo install cargo-audit --locked --version 0.23.0
cargo audit --file Cargo.lock --deny warnings
cargo audit --file fuzz/Cargo.lock --deny warnings
```

The `post` command (`rust/post-cli`, ADR 0042, ADR 0050) is the command-line
tool and the upgrade runner: `post keygen`, `post encrypt`, `post decrypt`,
`post inspect`, `post upgrade plan` and `post upgrade run`; see
`rust/post-cli/README.md`. `post decrypt` to standard output streams verified
chunks, so only exit status 0 means the object was complete and authentic.
The `unstable-format-1` feature lets it write the test-only format 1 for the
drill; it goes away at 1.0.

### Interop matrix and upgrade drill

`tools/interop/run.py` builds each library's interop tool and checks that
every library reads every other library's objects, and every library's
re-wrap, header transform and re-encrypt output (ADR 0035); see
`tools/interop/README.md`. `--impls java,go` and `--operations rewrap` run
subsets.

`tools/drill/run.py` is the upgrade drill (Phase 3): it builds a store of
v0.1 objects from all three libraries and the vectors, upgrades it with
`post` through interruptions and a resume, and checks that every library
reads every object back unchanged. CI runs both.

### Releases

[`RELEASING.md`](RELEASING.md) has the one-time setup and the per-release
checklist (ADR 0051, ADR 0052). A `vX.Y.Z` tag runs
`.github/workflows/release.yml`; nothing publishes without the maintainer's
approval in its environment (`release-maven`, `release-crates`,
`release-go`). Versions live in
`java/post/build.gradle.kts`, `rust/post-envelope/Cargo.toml` and
`rust/post-cli/Cargo.toml` and must agree (`python3 -m unittest discover -s
tools/release` tests the checker). The SBOM tools run only in that workflow,
never in a build.

## Repository map

| Path        | Contents |
| ----------- | -------- |
| `spec/`     | `post.md` (the specification), `threat-model.md` |
| `registry/` | registry JSON, its schema, per-language generators |
| `vectors/`  | JSON vectors consumed by every library |
| `adr/`      | decision records; index in `adr/README.md` |
| `java/`     | Gradle build for the Java reference library |
| `go/`       | Go library (ADR 0033) |
| `rust/`     | Rust library `post-envelope` (ADR 0034) |
| `tools/`    | interop matrix (`interop/`), provider vectors (`provider-vectors/`); later the CLI and upgrade runner |
| `reports/`  | phase reports and survey evidence |
| `docs/`     | planning documents and the original prompt (`prompt.md`); historical, not maintained |

## Pinned external references

- HPKE: RFC 9180; post-quantum KEMs: draft-ietf-hpke-pq-05 (July 2026), which
  uses the hybrids of draft-irtf-cfrg-concrete-hybrid-kems (-03 cited; -04 is
  editorial for MLKEM1024-P384). Test vectors:
  `https://github.com/hpkewg/hpke-pq/blob/main/test-vectors.json`.
- ML-DSA: FIPS 204 (NIST ACVP vectors).
- Java provider: Bouncy Castle `bcprov-jdk18on` 1.87 (see ADR 0022).
