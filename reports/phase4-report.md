<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 4 report: a usable, published 0.x release

- **Date:** 2026-12-11
- **Scope:** `reports/phase4-plan.md`: the `post` command line, JWK readers
  in Java and Go, hardening carried over from earlier phases, and 0.x
  release engineering, under ADR 0044 (no 1.0 freeze while the default
  suites rest on Internet-Drafts). Commits from a6cc9d8 to the commit that
  adds this report; none pushed and none signed off. Work was paused twice
  at the maintainer's request (2026-12-09 and 2026-12-10) and resumed
  without loss.

## Gate

| Gate item | Status | Evidence |
| --- | --- | --- |
| Upstream checks | PASS | Run on 2026-12-11 (README "Upstream checks"): draft-ietf-hpke-pq still -05, draft-irtf-cfrg-concrete-hybrid-kems still -04, RFC 9180bis (draft-ietf-hpke-hpke-06) not yet numbered, hpke-pq `test-vectors.json` unchanged since `11b5b954`, hpke-pq PR #63 still open. FIPS 203 and 204 have NIST planning notes for future corrections, but no revision. "Last checked" date updated |
| Builds green, vectors byte-identical, ADRs | PASS | Java: 326 tests, `./gradlew build --rerun-tasks` (includes `VectorsUpToDateTest`). Go: `gofmt`, `go vet` and `go test -race` with and without `post_unstable_format_1`. Rust: `cargo fmt`, `clippy -D warnings`, 113 workspace tests, and the `unstable-format-1` tests. `cargo audit` clean on both lockfiles; `tools/check-licenses.py` and REUSE lint pass. ADRs 0044 to 0053 record every new decision |
| CLI | PASS | `post keygen`, `post encrypt` and `post decrypt` (ADR 0050): 20 integration tests and unit tests covering tampering with the header, header MAC, a middle chunk and the final chunk, a dropped final chunk, truncation and trailing bytes, through a file and through standard output; forged signatures; wrong keys and PSKs; bad options; closed output streams; special-file and symlinked destinations. Interop: 4 writers (Java, Go, Rust, the CLI) × 4 readers × 11 cases, plus re-wrap 9 × 4 × 4, transform 9 × 4 × 4 and re-encrypt 9 × 4 × 3 |
| JWK | PASS | `vectors/jwk.json`: 204 vectors (31 valid, 173 invalid), passed by Java, Go and the Rust `post` tool |
| Hardening | PASS, one deviation | Index ≥ 2^32 branches tested in all three libraries through a test-only lower limit (each test fails with its branch disabled). RustSec check (ADR 0046) and the default-build `--format 1` check run in CI. Go stdlib questions answered (below). The Go interop tool uses a build tag instead of its own module (ADR 0045; see Deviations) |
| Fuzzing | PASS | On the final code, no findings. Java: header parser 601 s, 59,451,417 runs; body reader 181 s, 56,190; JWK reader 600 s, 514,573. Go: `FuzzHeaderParser` 10 min, 74,231,190; `FuzzBodyReader` 3 min, 5,298,463; `FuzzOpenPSK` 3 min, 4,111,537; `FuzzJWK` 10 min, 37,480,480. Rust (nightly, cargo-fuzz): `header_parser` 601 s, 19,595,475; `body_reader` 181 s, 49,277. The JWK runs were on the code before ADR 0053; after it, 2-minute runs (Java 105,860, Go 7,735,351) found nothing |
| Release | PARTIAL | The release workflow, packaging, SBOMs and attestations are built and tested locally (below). Building signed artifacts and SBOMs from a test tag needs the repository on GitHub: a push and a `v0.2.0-test.1` tag, which only the maintainer can do. The first 0.x publish waits on that rehearsal and on the maintainer's go-ahead |
| Independent review | PASS | Three internal reviews (the CLI, the JWK readers, the release engineering), all findings fixed (below). No external reviewer for now (maintainer's decision) |
| Report | this document | |

## What was built

- **Decisions:**
  - ADR 0044 keeps post at 0.x while an Active suite rests on an Internet-Draft. The README lists every document post follows, with revisions, status and pinned vectors, plus the manual upstream checks.
- **Hardening:**
  - Chunk-limit tests in Java, Go and Rust, through test-only hooks that can only lower the limit.
  - Go's format 1 preview behind the `post_unstable_format_1` build tag (ADR 0045).
  - CI checks that a default `post` build refuses format 1, whether built alone or with the workspace.
  - cargo-audit 0.23.0 in CI (ADR 0046).
- **The `post` command line** (ADR 0050):
  - `keygen` writes a private and a public JWK Set, with the private file at mode 0600, and never overwrites.
  - `encrypt` writes only Active suites and format 0.
  - `decrypt` writes a file only after the final chunk (and any signature) verifies, through a private temporary file and a no-clobber hard link. To standard output it streams only verified chunks, and only exit 0 means complete and authentic.
  - Exit codes are 0, 1 or 2, with uniform messages.
  - The upgrade runner skips (and keeps) the CLI's temporary files.
  - The runner's remaining limits are documented in `rust/post-cli/README.md`.
- **JWK readers** (ADRs 0048, 0049, 0053; spec 8.4, 8.5, 15.1):
  - Strict JSON in all three languages (RFC 8259 and I-JSON, 1 MiB, 32 levels of nesting, no duplicate names after unescaping).
  - Strict base64url, and the `kid` checked against the post key ID.
  - Public-only and private reads.
  - One `format` error for every failure.
  - JWK Sets skip well-formed keys of unknown post wrap suites (ADR 0053), so that adding a new suite does not lock out older readers. Every other defect rejects the set.
  - The Rust tool's parser holds key text only in zeroizing buffers that are never reallocated.
- **Release engineering** (ADRs 0051, 0052; `RELEASING.md`, `CHANGELOG.md`):
  - Version 0.2.0 for every library; a library's major and minor version match the spec it implements.
  - `release.yml`: a `vX.Y.Z` tag runs the full CI and the advisory check, then builds the Java jars, both crates and `post` binaries for Linux x86_64 and aarch64 and macOS aarch64 and x86_64.
  - Sigstore build-provenance attestations on every released file except `SHA256SUMS`.
  - CycloneDX 1.6 SBOMs from each ecosystem's own tool, run only in jobs that cannot attest.
  - Publishing to Maven Central (PGP-signed) and crates.io, and the Go tag, each in its own protected environment. Each job publishes only bytes identical to the attested build.
  - Tags with a suffix are rehearsals and never publish.
- **Dependency updates:**
  - `serde_json` 1.0.157 and `serde` 1.0.230 (three RustSec advisories, one a stack overflow on untrusted input; `serde` 1.0.229 yanked).
  - `p521` 0.14.1 (RUSTSEC-2026-0662). `p521` comes in through `hpke`'s `nistp` feature; post does not use P-521.

## Go standard library findings (Go 1.27.4)

- **PSK mode for KEM 0x0051:** not available. `crypto/hpke` hard-codes mode 0. golang/go#75300 was the package proposal, shipped in Go 1.26 without PSK mode. W-0x0002 stays on `internal/hpkepsk` (ADR 0026).
- **Sender-side known-answer tests:** still blocked. The derandomization hooks are unexported, and the hybrid KEM's P-384 ephemeral key comes from the global random source.
- **golang/go#83018** (hybrid seed rejection sampling): not fixed.

## Reviews and their outcome

**The CLI** (no high, one medium, several low; all fixed):

- **Medium:** a `post encrypt` killed mid-write left a temporary file that the upgrade runner treated as a damaged object, failing every later run. The runner now recognises the CLI's pattern and skips (never deletes) such files.
- **Low:**
  - exit status 101 on a closed stdout or stderr, and on non-UTF-8 arguments;
  - un-erased copies of `priv` text from `serde_json`;
  - a wrong `--force` hint in `keygen`;
  - special-file and symlink-to-special-file destinations replaced with `--force`;
  - a missing "discard" reminder;
  - the interop driver rejecting the strict and CNSA policies.

**The JWK readers** (no high, two medium, several low; all fixed or decided):

- **Medium:**
  - a quadratic duplicate-name check in Rust (about 10 s on a 1 MiB file; now 0.13 s);
  - eight negative vectors that failed on the `kid` before the rule they name. Their `kid`s are recomputed; no library had accepted any of them.
- **Design:** the reviewer pointed out that a key of a newer suite would lock older readers out of a shared set. The maintainer decided to skip such keys (ADR 0053).
- **Low:**
  - an unbounded key-file read in Rust;
  - an un-erased seed copy in Java;
  - a dead branch;
  - missing vectors for the 1 MiB limit and for escaped duplicate names.
- **Follow-ups found while fixing:**
  - the PSK file had the same unbounded read and quadratic duplicate check;
  - PSK values and key-file text could leave un-erased copies when their buffers grew. Key files are now read into one allocation that never grows.
- **Differential testing:** the reviewer ran about 20,000 generated inputs through all three readers and found no disagreement.

**The release engineering** (two high, four medium, several low; all fixed in the workflow and docs):

- **High:**
  - all three publish jobs shared one environment, so the Go tag could not be held back. There are now three environments, each with only its own secrets.
  - nothing restricted who could create `v*` tags. `RELEASING.md` now requires a tag ruleset, and the approver compares the run's commit and workflow files against `main`.
- **Medium:**
  - the crates.io token was exposed to dependency build scripts (now `--no-verify`, after verifying and comparing the crates);
  - recovery from half-finished releases (the crates.io job skips published crates, the Maven status poll retries, and `RELEASING.md` has recovery steps);
  - Maven Central rate limits (Google's mirror, checksum pin kept);
  - SBOM tools ran in jobs that could attest (now separate read-only jobs).

## Deviations from the plan

- **Go interop tool:** the plan said to move it to its own module. A separate module cannot import `internal/preview`, so the format 1 switch went behind a build tag instead (ADR 0045), Go's counterpart of Rust's `unstable-format-1`.
- **`post keygen` does not generate PSKs.** That would need a direct random-number crate, a new dependency. The README shows how to make a PSK file.
- **JWK Sets skip unknown-suite keys** (ADR 0053, partly superseding ADR 0048). This was a maintainer decision prompted by the review.
- **No external review brief;** the maintainer chose no external reviewer for now.
- **The release rehearsal has not run** (see Gate).
- **Go module path:** still `github.com/wolpert/post/go`. It changes when the repository moves to `github.com/codeheadsystems/post` (ADR 0033), before the first `go/` tag.

## Open issues for Phase 5

- **Before the first release** (maintainer):
  - set up the accounts and environments in `RELEASING.md` (Central Portal and the `com.codeheadsystems` namespace, the PGP key, the crates.io token, the `release-maven`, `release-crates` and `release-go` environments, and the tag ruleset);
  - push, and run the `v0.2.0-test.1` rehearsal. It is the first test of the GitHub-side steps, the pinned JDK `21.0.13+9` in `setup-java`, and whether a ruleset bypass can include GitHub Actions;
  - decide whether the repository moves before the first Go tag, and confirm that `post` ships both on crates.io and as binaries (ADR 0051).
- **CI has not run any Phase 4 job;** the first push will.
- **Upstream:**
  - draft-ietf-hpke-pq-05 and the hybrid-KEMs draft expire on 2027-01-07;
  - RFC 9180bis is close to publication;
  - hpke-pq PR #63 would give W-0x0002 direct PSK-mode vectors;
  - review NIST's errata lists for FIPS 203 and 204 for anything that affects post.
- **Carried over:**
  - Go sender-side known-answer tests;
  - Go PSK mode (W-0x0002 stays on our own code, which still needs external review, ADR 0026);
  - golang/go#83018;
  - external review before 1.0.
- **Runner limits** (documented):
  - one process and local directories only;
  - each object read twice;
  - extended attributes and ACLs not copied;
  - stale-lock detection only on Linux and the same host;
  - a write between the final identity check and the rename can be lost;
  - the CLI takes no store lock, so `post encrypt` into a store under upgrade is unsupported.
- **Minor:**
  - the `post` tool's check for the same `kid` across key files ignores skipped unknown-suite keys (a missing error, not a wrong result);
  - Java's javadoc missing-comment lint is off (about 100 public members lack comments);
  - the `format_1_targets_need_the_unstable_feature` test failed once right after a fresh build and never again in more than 15 runs;
  - the libraries do not report skipped JWKs to callers;
  - macOS binaries are not notarized.
