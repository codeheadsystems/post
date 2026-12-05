<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 2 report: the Go and Rust libraries

- **Date:** 2026-12-05
- **Scope:** `reports/phase2-plan.md`: the Go and Rust libraries, the
  cross-language interop matrix, CI, and fuzzing. 32 commits after the
  Phase 1 report (96017ee), none pushed and none signed off.

## Gate

| Gate item | Status | Evidence |
| --- | --- | --- |
| Builds are green | PASS | Java: `./gradlew build --no-build-cache --rerun-tasks`, 90 tests, 0 failures. Go: `gofmt -l` empty, `go vet ./...` clean, `go test ./...` 28 tests and 95 subtests, 0 failures, also under `-race` and `GODEBUG=fips140=on`. Rust: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` clean, `cargo test --locked` 27 unit, 4 integration and 1 doc test, 0 failures, also on Rust 1.88 (the declared minimum) |
| Shared vectors | PASS | Go and Rust each decrypt all 15 known-answer vectors and check the section 6 intermediates, fail all 44 negative vectors with the expected type (in memory and through a source returning 1 to 7 bytes per read), and pass all 3 upgrade vectors. Rust rebuilds all 15 known-answer and 3 upgrade objects byte for byte, including the signed one. Go rebuilds the 3 W-0x0002 objects and, for the others, the header MAC and body from the recorded DEK and `object_id` (ADR 0033) |
| Providers | PASS | Rust: draft-05 HPKE for KEMs 0x0042, 0x0050, 0x0051; the RFC 9180 PSK vectors its features compile (8 of 24); the PSK cross-check; ACVP ML-DSA-87; Wycheproof HKDF-SHA-384, HMAC-SHA-384, AES-256-GCM. Go: `crypto/hpke` against draft-05 (recipient side); `crypto/mldsa` against ACVP keyGen and sigVer; Wycheproof. Go's own W-0x0002 (ADR 0026): byte for byte against the draft-05 0x0051 vector, all 24 RFC 9180 PSK key schedules, the PSK cross-check and post's W-0x0002 vectors |
| Registry | PASS | Generated Go (`registry_gen.go`) and Rust (`registry.rs`) constants are committed; `TestRegistryUpToDate` and `generated_registry_is_up_to_date` fail on drift |
| Interop | PASS | `tools/interop/run.py`: 3 encrypters × 3 decrypters × 11 cases, and 9 encrypt-then-re-wrap pairs × 3 decrypters × 4 cases, all `ok` (about 19 s) |
| Fuzzing | PASS | On the final code, concurrently on 16 cores, no findings: Go `FuzzHeaderParser` (with the re-encoding identity check) 600 s, 43,819,356 executions; Go `FuzzBodyReader` 240 s, 1,724,138; Go `FuzzOpenPSK` (W-0x0002) 240 s, 1,192,468; Rust `header_parser` (AddressSanitizer, re-encoding identity) 611 s, 54,858,532; Rust `body_reader` 251 s, 113,730. The workers' earlier runs (Go 630 s, Rust 661 s on the header parsers) also found nothing. Java's parser is unchanged since its 661 s Phase 1 run |
| No regressions | PASS | `git diff 96017ee -- vectors` is empty; regenerating in a fresh JVM changes no vector or seed file |
| Report | this document | |

## What was built

- **Go** (`/go`, module `github.com/wolpert/post/go`, ADR 0033): the
  standard library only, Go 1.27 or newer. `crypto/hpke` for W-0x0001,
  W-0x0003 and W-0x8001; W-0x0002 on `crypto/mlkem`, `crypto/ecdh`,
  `crypto/sha3` and `crypto/hkdf` in `internal/hpkepsk` (ADR 0026). Streaming
  `Encryptor` (`io.WriteCloser`) and `Decryptor` (`io.Reader`), `KeyProvider`
  and `LocalKeyProvider`, `Policy` with every named preset, `Inspect`,
  `Upgrader.Rewrap`, and four sentinel errors. Registry generator inside the
  module (`go generate`). Native fuzz targets for the header parser (with a
  re-encoding identity check), the body reader and the W-0x0002 open path.
- **Rust** (`/rust`, crate `post-envelope`, ADR 0034): `hpke` 0.15.2 for every
  wrap suite and RustCrypto for the rest, all pinned with `=`.
  `#![forbid(unsafe_code)]`; secrets zeroize on drop. A `Write` encryptor
  with `finish()`, a `Read` decryptor, the same concepts as Java and Go, one
  `Error` enum with the four types and a separate `ConfigError` for writer
  misuse. Registry generator as a workspace member; cargo-fuzz targets for
  the header parser and the body reader.
- **Interop matrix** (ADR 0035): `tools/interop/cases.json`, one tool per
  library (Java's `InteropTool` in the test source set, Go's
  `internal/cmd/post-interop`, Rust's unpublished `post-interop`), and the
  driver `run.py`. The tools use only public APIs with production randomness.
- **CI** (`.github/workflows/ci.yml`): REUSE lint; Java build, fresh-JVM
  vector regeneration and a 60 s Jazzer run; Go format, vet, race tests and
  30 s fuzz runs; Rust format, clippy, tests on 1.96 and 1.88, the license
  check and 60 s fuzz runs on a pinned nightly; the full interop matrix.
  Actions are pinned to commit SHAs, permissions are read-only. **The
  workflow has not run yet**: it was written and its commands run locally,
  but it runs only once pushed.
- **Repository hygiene:** the repository is now REUSE 3.3 compliant (it was
  not: `LICENSES/` was missing and prose quoting SPDX tags confused the
  linter). The upstream provider vectors moved to
  `tools/provider-vectors/data` so all three libraries share one copy, and
  the RFC 9180 subset now keeps the key-schedule values. `run.sh` no longer
  breaks when `CDPATH` is set. `tools/check-licenses.py` enforces ADR 0037.

## Spec defects found by the second and third implementations

Both libraries were built from the spec first; every place where the Java
code had to settle a question was treated as a spec defect. None changed the
wire format, the key schedule or the vectors. All are fixed in
`spec/post.md` (change log, Appendix C).

1. **Writer rules contradicted each other** (7.1 against the 11.3 table, which
   let test builds write Proposed suites). Java and Go agree on "Active only;
   test-only and experimental IDs only in test builds". ADR 0036 records it
   and section 11.4's process now uses test-only entries for candidates.
2. **Scope of the four error types** (7.4): they cover reading objects; stream
   I/O errors pass through and writer configuration errors are usage errors.
3. **Key-provider answers for another key ID or suite** (7.2, 9): "not held".
4. **Re-wrap and suite states** (12.2): the writer rules apply to the new
   recipients and the signer; the content suite is kept whatever its state.
5. **DEK length** (7.2): the content suite's, not a literal 32.
6. **Seeds whose EC rejection sampling fails** (8.1): invalid keys; Go's
   `crypto/hpke` samples further instead (golang/go#83018).
7. **`ikmE` layouts** (15.1): stated per KEM, read as a stream (MLKEM768-P256
   rejection sampling may consume only a prefix).
8. **What "can derandomize" means** (15.1): every random input, including
   ML-DSA signing; otherwise check the header MAC and body.
9. **Vector file members** (15.1): the exact JSON names, `null` values, the
   upgrade vector fields, and which keys decrypt an upgrade vector's
   `expected` object.
10. **The `strict` and `cnsa` presets** (15.2): Rust had to read Java to match
    them; a library that offers them must give them the shared meaning.
11. **An input-stream error ends the read** (7.2): found by the Rust review;
    Go stopped, Java and Rust resumed. All three now stop.

## Deviations, and why

- **Phase 2 scope:** `docs/prompt.md` covered Phases 0 and 1 only. I defined
  Phase 2 and its gate in `reports/phase2-plan.md` from the project plan and
  the Phase 1 open issues.
- **Go module path:** `github.com/wolpert/post/go`, where the repository lives,
  not the codeheadsystems organization the plan named (ADR 0033). Moving the
  repository changes every Go import path; do it before any Go release.
- **Go W-0x0002 test randomness** comes from an unexported function hook that
  test code fills with `crypto/mlkem/mlkemtest`, because production code
  cannot derandomize ML-KEM without importing a test package. The ADR 0023
  property is unchanged.
- **Go provider checks:** ACVP sigGen vectors carry expanded private keys,
  which `crypto/mldsa` cannot load, so Go's signing is covered by verifying
  Java's signed vector and by round trips.
- **Rust dependency licenses:** ADR 0034 said "MIT or Apache-2.0 only"; the
  pinned tree cannot meet that (`subtle`, required by `hpke`, is
  BSD-3-Clause). ADR 0037 replaces the clause: shipped code must be
  permissive and MIT-compatible, never-distributed tooling may be weak
  copyleft (as JUnit's EPL-2.0 is), and strong copyleft is used nowhere.
- **Rust details:** minimum Rust 1.88 (from `sha2`); a third workspace member
  for the registry generator; a doc-hidden `fuzzing` feature that exposes
  only the parser's re-encoding check (no randomness, no test switch); writer
  misuse reported as `ConfigError`.
- **New ADRs:** 0033 (Go), 0034 (Rust), 0035 (interop and CI), 0036 (writer
  rules), 0037 (dependency licenses).

## Independent reviews

Separate reviewers read each library against the spec and ADRs and probed
it with their own tests. Neither found a critical or high-severity issue.
Fixed:

- **Go, medium:** `DecryptBytes` returned the plaintext read so far together
  with the error after a body failure. It now returns nil and erases it; the
  negative-vector, truncation and fuzz tests check this.
- **Go, low:** a closed `Reader` whose final chunk was buffered reported a
  clean end of stream; `Read` now returns `ErrClosed` after `Close`. A
  zero-value signing key from a provider no longer panics the writer.
- **Rust, medium:** the HMAC and HKDF state behind `K_hdr` and `K_body` was
  not erased (the `zeroize` features of `hmac` and `sha2` were off); a
  compile-time test now guards it.
- **Rust, medium:** every read of the input zero-filled a buffer the size of
  a chunk, so a source returning one byte at a time cost 4.1 s of CPU for a
  1 MiB chunk; it now costs 6.4 ms.
- **Rust, low:** input errors were not sticky (and the same in Java, see
  defect 11); ML-DSA seed copies sat on the stack outside zeroizing buffers;
  two doc comments overstated what "complete" means for signed objects
  whose verification key is not held.
- **Tests added from the reviews:** short, half and one-byte reads, data
  returned with end of stream, `Interrupted` errors, truncation around every
  chunk boundary and the footer, body mutations read in small pieces,
  sinks failing at every 97th offset, malformed `enc` points in Go's
  W-0x0002 code, and a license check in CI.

Accepted and recorded rather than changed:

- Go's exported suite variables are mutable pointers; in-process code could
  overwrite them, but cannot create a test-only suite.
- `hmac` 0.13 leaves its key-xor-pad block on the stack during key setup;
  Go cannot erase key copies inside `crypto/hpke`, `crypto/mldsa` or AES-GCM.
  Plaintext buffers are not erased in any library.
- `GODEBUG=fips140=only` is unsupported in Go (counter-nonce AES-GCM).
- Rust's `hpke` features pull in X-Wing, X25519, P-256 and P-521 code that
  post does not use.

## Open issues for Phase 3

- **Header transform and re-encrypt** (Phase 3), and the upgrade drill.
- **CI has never run;** the first push will exercise it. Rust fuzzing runs on
  a pinned nightly (2026-10-03) that will need updates.
- **Go sender-side known-answer checks** for the `crypto/hpke` suites and
  signatures wait on the standard library exposing derandomized hooks; Go's
  W-0x0002 code needs external review (ADR 0026), and should switch to the
  standard library when golang/go#75300 lands.
- **Seed rejection sampling:** Go's `crypto/hpke` accepts the (below 2^-192)
  seeds the spec says to reject (golang/go#83018).
- **Index ≥ 2^32 branches** are not exercised by any test in any library;
  they need a test that injects a lower limit.
- **RustSec advisories** are not checked in CI (no `cargo audit`).
- **draft-ietf-hpke-pq-05 expires on 2027-01-07** (from Phase 1).
- **Packaging:** publishing `post-envelope`, tagging the Go module, and the
  Java Maven coordinates are not set up; release SBOMs are planned.
- **Toolchains used here:** Go 1.27.4 was installed in `~/sdk/go1.27.4`
  (checksum verified) and Rust 1.88.0 through rustup (which also updated
  itself to 1.29.3).
