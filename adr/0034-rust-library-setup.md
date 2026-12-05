<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0034. Build the Rust library on the hpke crate and RustCrypto

- **Status:** Accepted; the license clause is superseded by ADR 0037
- **Date:** 2026-12-05
- **Related:** ADR 0002, ADR 0003, ADR 0004, ADR 0005, ADR 0022, ADR 0023, ADR 0035

## Context

Rust is a tier 1 language (ADR 0003). The Phase 0 survey found:

- `hpke` 0.15.2 (MIT OR Apache-2.0) supports KEMs 0x0051, 0x0042 and 0x0050,
  base and PSK mode, and can be derandomized through
  `setup_sender_with_rng`. It reproduced the draft-05 vectors and agreed with
  Bouncy Castle and `hpke-rs` on PSK mode.
- `hpke-rs` 0.8.1 does the same but is MPL-2.0.
- `aws-lc-rs` has no HPKE, and its ML-DSA signing takes no context string.
- RustCrypto has ML-DSA-87 with contexts (`ml-dsa`), AES-256-GCM, HKDF, HMAC
  and SHA-384.

The crate name `post` is taken on crates.io by an unrelated 2020 crate.

## Decision

- **Crate:** `post-envelope` (library `post_envelope`), in `/rust`. The
  `/rust` directory is a Cargo workspace with the library, an unpublished
  interop tool (`post-interop`, ADR 0035) and, outside the workspace,
  cargo-fuzz targets.
- **Edition and MSRV:** edition 2024; `rust-version` is the highest minimum
  that the pinned dependencies need, recorded in `Cargo.toml`.
- **Dependencies:** `hpke` 0.15.2 for every wrap suite, and RustCrypto crates
  for ML-DSA-87, HKDF, HMAC, SHA-384, AES-256-GCM, constant-time comparison
  and zeroization, each with default features off where possible. Every
  dependency is pinned with `=` in `Cargo.toml`, `Cargo.lock` is committed,
  and every crate in the dependency tree must be MIT or Apache-2.0 licensed
  (or dual-licensed with one of them). The exact list lives in
  `rust/post-envelope/Cargo.toml` and the Phase 2 report.
- **Provider conformance (as ADR 0022 for Java):** tests run the upstream
  vectors in `tools/provider-vectors/data` against the pinned crates. A
  dependency upgrade lands only if they pass and the shared vectors still
  reproduce byte for byte.
- **Test randomness (ADR 0023):** the library takes all randomness (DEK,
  `object_id`, HPKE encapsulation, ML-DSA signing randomness) from a
  crate-private RNG parameter; the public API always passes the operating
  system's RNG. The scripted RNG and the switch that allows the test-only
  suite W-0x8001 exist only under `#[cfg(test)]`, so no build of the
  published crate can select them. The vector tests are unit tests inside the
  crate, and they rebuild every known-answer and upgrade vector byte for byte.
- **Safety:** `#![forbid(unsafe_code)]`; secrets are wrapped in types that
  zeroize on drop.
- **Registry:** a generator writes the Rust constants from
  `registry/post-registry.json`; the output is committed, because a published
  crate cannot reach the registry file, and a test fails if it differs from a
  fresh generation.
- **Fuzzing:** cargo-fuzz (nightly) targets for the header parser and the
  body reader.
- **Lints:** `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`
  are part of the build.

## Consequences

- The replay RNG depends on the order in which `hpke` reads randomness, as the
  Java test source depends on Bouncy Castle's order. Exact pins and the
  byte-for-byte vector tests catch a change.
- `hpke` is a 0.x crate without a paid audit; external review before 1.0
  should cover how post uses it.

## Alternatives considered

- **`hpke-rs`:** MPL-2.0 is file-level copyleft; usable from MIT code but it
  needs a legal check that `hpke` does not.
- **A `[lib] name = "post"` under the `post-envelope` package:** shorter
  imports, but a name clash for anyone who also depends on the other `post`
  crate, and confusing in documentation.
- **Cargo feature for test hooks:** any downstream crate could enable it,
  which ADR 0023 forbids.
