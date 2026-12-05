<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0035. Run a cross-language interop matrix from one corpus, in CI

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0002, ADR 0003, ADR 0023, spec section 15.3, `tools/interop/README.md`

## Context

The shared vectors are written by Java with test randomness. They prove that
every library reads Java's objects, but not that Java (or anyone) reads what
Go and Rust write with production randomness. Spec section 15.3 makes the
cross-language matrix part of conformance. The project plan puts the matrix
in CI.

## Decision

- **Corpus:** `tools/interop/cases.json` lists objects to encrypt (recipients,
  signer, chunk size, plaintext length, and how to read each back) and
  re-wrap operations on them. Plaintexts are generated (`i mod 251`), so the
  corpus is small and language-neutral. It uses only suites a production
  writer may select; W-0x8001 stays in the shared vectors.
- **One tool per library**, built from test or tooling code, never shipped in
  the library, with three commands (`encrypt`, `rewrap`, `decrypt`), one JSON
  result line per case, and fixed exit codes. The contract is in
  `tools/interop/README.md`.
- **Driver:** `tools/interop/run.py` (Python 3, standard library only) builds
  each tool, then runs every encrypter against every decrypter, every
  re-wrapper against every source, and every decrypter against every
  re-wrapped corpus (for three libraries: 9 encrypt pairs and 27 re-wrap
  chains). It fails on any result other than `ok`, on a missing result, and
  on an exit status that disagrees with the results.
- **CI:** a GitHub Actions workflow builds and tests Java, Go and Rust,
  checks generated registry code and vectors for drift, runs short fuzz
  smoke tests, and runs the full matrix. Actions are pinned to commit SHAs.
  Long fuzz runs stay manual and are recorded in phase reports.

## Consequences

- A new library joins by implementing the tool contract and adding one entry
  to the driver.
- The matrix grows as the cube of the number of libraries; at six libraries
  it is still a few hundred tool runs of a few seconds each.

## Alternatives considered

- **Each library decrypting the others' committed objects:** needs committed
  binaries per library and still misses production randomness drift.
- **Gradle, Go or Cargo as the driver:** ties the matrix to one ecosystem.
