<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Changelog

One section per release, newest first. The release workflow puts the
section for the tagged version into the GitHub release notes, after a notice
that the format is pre-1.0 (ADR 0044, ADR 0051). Before tagging, replace
`Unreleased` with the release date, as in `## 0.2.0 (2026-12-31)`; the
workflow refuses to publish without a heading of that form.

Versions: the libraries' `MAJOR.MINOR` is the specification version they
implement (libraries 0.2.x implement specification 0.2).

## 0.3.0 (Unreleased)

- Specification 0.3, registry 0.3.0. Signature suite S-0x0002
  (SLH-DSA-SHAKE-256s) is Active: the Java and Rust libraries write it, and
  their policies accept it, except `cnsa`. The Go library leaves it out and
  refuses objects that use it under every policy (ADR 0061). The wire format
  is unchanged. Its vectors moved to `vectors/s-0x0002.json`.
- `post`: `keygen`, `encrypt`, `decrypt`, `inspect` and `upgrade` work with
  S-0x0002 keys and signatures. `encrypt` and `upgrade run` print a `note: `
  line on standard error before signing with it, since each signature takes
  about a second.
- `post`: an option's value may start with `--`. A `kid` is base64url, so
  about one key in 4,096 has a `kid` that starts with `--`; `--to` and
  `--signer` refused such keys as a missing value (exit status 2).

## 0.2.0 (2026-12-12)

The first published release: specification 0.2, registry 0.2.0, and the
Java, Go and Rust libraries with the `post` command.

- Specification 0.2 with `format_major = 0`; `format_major = 1` is defined
  as a test-only preview of 1.0 (ADR 0039), which default builds cannot
  write.
- Wrap suites W-0x0001 (MLKEM1024-P384), W-0x0002 (MLKEM1024-P384 with a
  pre-shared key) and W-0x0003 (ML-KEM-1024); content suite C-0x0001
  (AES-256-GCM); optional ML-DSA-87 signatures (S-0x0001). The test-only
  W-0x8001 is withdrawn (ADR 0041).
- Upgrades: re-wrap, header transform and re-encrypt (ADR 0040), and the
  `post upgrade` runner (ADR 0042).
- The `post` command: `keygen`, `encrypt`, `decrypt`, `inspect` and
  `upgrade` (ADR 0050).
- Strict JWK and JWK Set readers in the Java and Go libraries and the
  `post` command (ADR 0048, ADR 0049). The Rust library does not read JWKs
  yet; Rust programs load keys from their seeds.
- Release engineering: packages for Maven Central and crates.io, a Go
  module tag, `post` binaries, CycloneDX SBOMs and build provenance
  attestations (ADR 0051, ADR 0052).
- Trial suites (ADR 0057): every registry entry has a tier, and trial
  suites record their upstream revision, known-answer files and a review
  date. Reader policies gain an allow-list (`allowSuite` in Java,
  `allow_suite` in Rust) and an Optional-tier switch; no preset admits a
  trial suite, and `allowExperimental` no longer admits one. Only test
  builds write trial suites. The Java and Rust inspectors and
  `post inspect` report a trial suite's tier, state, pinned revision and
  review date. Named policies combine with `+`, for example
  `require-signature+allow:S-0x0002`.
- Signature suite S-0x0002, SLH-DSA-SHAKE-256s (FIPS 205), as a Proposed
  trial suite in Java (Bouncy Castle) and Rust (`slh-dsa` 0.2.0): refused
  by every policy that does not name it, and written only by test builds
  (ADR 0059). Its vectors are in `vectors/trial/`. The Go library does not
  implement it and refuses such objects.
- Proposed, not implemented: a hybrid combiner for HQC and FrodoKEM, on
  hold until published vectors exist (ADR 0055); size limits for large KEM
  ciphertexts (ADR 0056); a signature list for two signatures in format 1
  (ADR 0058).
