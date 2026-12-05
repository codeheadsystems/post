<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 2 plan: the Go and Rust libraries

- **Date:** 2026-12-05
- **Scope:** the tier 1 libraries after Java (ADR 0003), the cross-language
  interop matrix, and CI. `docs/prompt.md` covered Phases 0 and 1 only, so
  this plan defines Phase 2 from the project plan (`docs/`), the Phase 1
  report's open issues, and ADRs 0026 and 0033 to 0035.

## What Phase 2 builds

1. **Go library** (`/go`, ADR 0033) and **Rust library** (`/rust`,
   ADR 0034), each with the same five concepts as Java, named in the
   language's idiom: streaming Encryptor and Decryptor, KeyProvider (local
   keys and PSKs), Policy (with the four named policies of spec section
   15.2), Inspector, and Upgrader (re-wrap only; header transform and
   re-encrypt are Phase 3). The same four error types (ADR 0031).
2. **Registry generators** for Go and Rust, with committed output and a drift
   test.
3. **W-0x0002 in Go** on standard-library primitives (ADR 0026).
4. **Interop matrix** (ADR 0035): the corpus, a tool per library, the driver.
5. **CI:** a GitHub Actions workflow for all three libraries and the matrix.
6. **Fuzzing** of the Go and Rust parsers and body readers.

Out of scope: the CLI and upgrade runner, header transform and re-encrypt
(Phase 3), JWK reader and writer, KMS adapters, FIPS mode, performance work.

## How the libraries are built

The spec is meant to be precise enough to build a conforming library without
reading the Java code. Go and Rust are built from `spec/post.md`, the
registry and the vectors first; wherever the Java code had to be consulted to
settle a question, that is a spec defect, recorded and fixed in the spec.

## Gate (Phase 2 is done when all of these hold)

- **Builds are green:** `./gradlew build` (Java), `go vet ./...`,
  `gofmt -l` (empty) and `go test ./...` (Go), `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings` and `cargo test` (Rust).
- **Shared vectors:** Go and Rust each decrypt all 15 known-answer vectors
  (checking the section 6 intermediates), fail all 44 negative vectors with
  the expected error type (also when the input arrives a few bytes at a
  time), and pass all 3 upgrade vectors. Rust rebuilds every known-answer and
  upgrade object byte for byte; Go rebuilds the unsigned W-0x0002-only ones
  (ADR 0033).
- **Providers:** the Rust crates pass the applicable upstream vectors in
  `tools/provider-vectors/data`; Go's W-0x0002 implementation reproduces the
  draft-05 vectors for KEM 0x0051, the RFC 9180 PSK key schedules, the PSK
  cross-check, and post's W-0x0002 vectors (ADR 0026).
- **Registry:** the Go and Rust constants are generated, and a test fails on
  drift.
- **Interop:** `tools/interop/run.py` passes for Java, Go and Rust (9
  encrypt pairs, 27 re-wrap chains).
- **Fuzzing:** the Go and Rust header parsers each run at least 10 minutes
  with no findings; the body readers and Go's W-0x0002 open path at least
  3 minutes each.
- **No regressions:** the vectors are unchanged, or any change is a spec fix
  landed with the spec, the vectors and every library in one commit.
- **Report:** what was built, the spec defects found by the second and third
  implementations, deviations, and open issues for Phase 3.
