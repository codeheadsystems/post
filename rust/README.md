<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# rust

The Rust library for post (tier 1), built as ADR 0034 describes: the crate
[`post-envelope`](post-envelope/) on `hpke` 0.15.2 and RustCrypto, for spec
v0.1 and registry 0.1.0.

| Path | Contents |
| --- | --- |
| `post-envelope/` | The library (published as `post-envelope`, imported as `post_envelope`). |
| `post-registry-gen/` | Generates `post-envelope/src/registry.rs` from `registry/post-registry.json`. Unpublished. |
| `post-interop/` | The `post-interop` tool of the cross-language matrix (`tools/interop`, ADR 0035). Unpublished; uses the test keys. |
| `fuzz/` | cargo-fuzz targets, outside the workspace. |

## Build and test

Requirements: Rust 1.88 or newer (edition 2024; `sha2` 0.11.3 needs 1.88),
and network access to crates.io the first time. Fuzzing needs a nightly
toolchain and `cargo-fuzz`.

```sh
cd rust
cargo build
cargo test                                   # vectors, provider conformance, registry drift, API tests
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo run -p post-registry-gen               # regenerate post-envelope/src/registry.rs after a registry change
cargo build --release --locked --bin post-interop   # the interop tool (tools/interop/run.py builds it too)
```

From the repository root, `tools/interop/run.py --impls java,rust` (or all
three libraries) runs the cross-language matrix.

### What the tests check

- **Shared vectors** (`post-envelope/src/tests/vectors.rs`, reading
  `/vectors`): all known-answer vectors decrypt (in memory, and from a source
  that returns 1 to 7 bytes per read) and are rebuilt byte for byte from
  their recorded inputs, with every intermediate value of spec section 6;
  every negative vector fails with exactly its error type, in memory and
  streamed; every upgrade vector decrypts and is rebuilt byte for byte.
- **Provider conformance** (`provider_conformance.rs`, reading
  `tools/provider-vectors/data`): `hpke` against the draft-ietf-hpke-pq-05
  vectors for KEMs 0x0042, 0x0050 and 0x0051 (key derivation, sender from
  `ikmE`, receiver, exports), the RFC 9180 PSK vectors it can run (DHKEM
  P-256 and P-521), and the PSK cross-check for 0x0042 and 0x0051; `ml-dsa`
  against NIST ACVP ML-DSA-87; `hkdf`, `hmac` and `aes-gcm` against
  Wycheproof. A dependency upgrade lands only if these and the vectors pass.
- **Registry drift** (`registry_drift.rs`): the committed `registry.rs` must
  equal a fresh generation.
- **API behaviour** (`api.rs`): chunk boundaries, writer rules, truncation,
  no plaintext after a failure, key provider failures, policies, re-wrap
  rules, inspection, and the parser's re-encoding identity.

The deterministic randomness that rebuilds vectors exists only under
`#[cfg(test)]` (ADR 0023): the published crate always uses the operating
system's RNG, and the test-only suite W-0x8001 is writable only from the
crate's own tests.

## Fuzzing

```sh
cd rust
mkdir -p fuzz/corpus/header_parser
# The header parser, seeded with the shared header seeds the Java vector generator writes:
cargo +nightly fuzz run -O header_parser fuzz/corpus/header_parser ../java/post/src/fuzz/seeds -- -max_total_time=600
# The body reader (no sanitizer: the crate forbids unsafe code, and the KEM dominates each run):
cargo +nightly fuzz run -O -s none body_reader -- -max_total_time=180
```

`header_parser` fails on a panic, on any error other than `format`, or on an
accepted header that does not re-encode to exactly its bytes.
`body_reader` puts fuzzed or mutated bodies after valid headers from the
shared vectors (unsigned and signed) and fails on a panic, any error other
than `authentication`, an accepted forgery, or released plaintext that is not
a prefix of the real plaintext. Crash reproducers go to
`fuzz/artifacts/<target>/`.

## Dependencies

Every dependency is pinned with `=` and `Cargo.lock` is committed (ADR 0034).
Direct dependencies of `post-envelope`: `hpke` 0.15.2, `ml-dsa` 0.1.2,
`aes-gcm` 0.11.1, `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.3,
`subtle` 2.6.1, `zeroize` 1.9.2, `getrandom` 0.4.3, `rand_core` 0.10.1.
Test-only: `serde_json`.
