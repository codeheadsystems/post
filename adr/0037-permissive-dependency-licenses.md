<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0037. Accept permissive licenses in dependency trees, never copyleft

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0005, ADR 0022, ADR 0033, ADR 0034 (supersedes its license clause)

## Context

ADR 0034 required every crate in the Rust library's dependency tree to be MIT
or Apache-2.0 licensed. The pinned tree (70 crates for `post-envelope`'s
normal and build dependencies) cannot meet that:

- `subtle` 2.6.1, which `hpke` requires, is BSD-3-Clause;
- `curve25519-dalek` 5.1.0 and `x25519-dalek` 3.0.0 are BSD-3-Clause, pulled
  in by `hpke`'s `mlkem` feature (for X-Wing, which post does not use);
- `unicode-ident` (build time only) is `(MIT OR Apache-2.0) AND Unicode-3.0`;
- `r-efi` (UEFI targets only) and `fiat-crypto` offer MIT among their choices.

The other libraries already rely on permissive non-MIT code: Go's standard
library is BSD-3-Clause, and Bouncy Castle's license is MIT-style. What
matters for an MIT project is that every dependency can be redistributed under
terms compatible with MIT, without copyleft obligations.

## Decision

- Every package that a post library ships with or links (normal and build
  dependencies) must be available under a permissive license compatible with
  MIT: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0 or
  the Bouncy Castle license. Where a package offers a choice (`OR`), at least
  one choice must be on this list.
- No copyleft license (GPL, LGPL, AGPL, MPL, EPL) as the only option.
- Test and build tooling that is never distributed with post (test
  frameworks, fuzzers, generators) may also use weak-copyleft licenses
  (EPL-2.0, MPL-2.0), because nothing of theirs ships; strong copyleft (GPL,
  AGPL) is not used anywhere.
- The license list of each tree is rechecked whenever a dependency changes,
  and recorded in the phase report or release notes. Release SBOMs (planned)
  will carry it.

This replaces the license clause of ADR 0034; the rest of ADR 0034 stands.

## Consequences

- `tools/check-licenses.py` enforces the rule for the Rust tree (every
  package in the workspace's resolved graph) and checks that the Go module
  has no dependencies; CI runs it.
- Rust keeps `hpke` 0.15.2 and RustCrypto unchanged.
- Shipping post means shipping BSD-3-Clause notices for `subtle` and the
  dalek crates (Rust) and for Go's standard library, as their licenses
  require.

## Alternatives considered

- **Strict MIT or Apache-2.0 only:** would rule out `hpke` (through `subtle`)
  and leave no Rust HPKE option without MPL-2.0 (`hpke-rs`).
- **Patch out `subtle`:** a fork of a constant-time crate is worse than its
  BSD license.

## Amendment (2026-12-05)

The first version also applied the rule to test-only dependencies, which
would have excluded JUnit (EPL-2.0), the Java test framework since Phase 1.
Test and build tooling that is never distributed may use weak copyleft; the
rule for shipped and linked code is unchanged.
