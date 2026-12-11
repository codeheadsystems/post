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

## 0.2.0 (Unreleased)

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
