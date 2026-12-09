<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0049. Parse JWK JSON with a small strict reader in each library

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** ADR 0020, ADR 0022, ADR 0033, ADR 0034, ADR 0037, ADR 0048, spec section 8.5

## Context

Reading JWKs (ADR 0048) needs a JSON parser. The project's hard rules ask
for a strict parser that rejects duplicate fields, trailing bytes and
anything over a documented limit, and forbid new dependencies without an ADR.

- **Java:** the library's only runtime dependency is Bouncy Castle (ADR 0022),
  which has no general JSON parser. The test-only `minijson` module is not
  part of the library and keeps the last of two duplicate members.
- **Go:** `encoding/json` (standard library, ADR 0033) silently keeps the
  last of two duplicate members, matches struct field names
  case-insensitively, replaces invalid UTF-8 and lone surrogates with U+FFFD,
  and has no size or depth limit of its own.
- **Rust:** `serde_json`, already a dependency of the `post` tool, keeps the
  last of two duplicate members in a `Value`, and its strings cannot be
  erased.

None of these meets section 8.5, and the differences between them would
make the three libraries disagree on the same input.

## Decision

- Each library parses JWK input with its own small JSON reader, scoped to
  JWKs: Java `JwkJson`, Go `jwkjson.go`, Rust `post-cli/src/json.rs`. Each
  implements RFC 8259 with the I-JSON rules of RFC 7493 and the limits of
  section 8.5: at most 1 MiB of input, at most 32 arrays and objects open at
  once, no byte order mark, no duplicate member names (compared after escapes
  are decoded), no lone surrogates, well-formed UTF-8, and nothing but
  whitespace after the value.
- String values are kept as bytes that the reader erases after use (Java,
  Go) or in zeroizing buffers (Rust), so the text of `priv` does not outlive
  the read. The caller still owns, and should erase, the input.
- No new dependency in any language.
- The readers are fuzzed (Jazzer in Java, `go test -fuzz` in Go) with the
  inputs of `vectors/jwk.json` as seeds, and checked against the shared
  vectors, which include duplicate members, escapes, every number form,
  invalid UTF-8, lone surrogates and the nesting limit.

## Consequences

- About 300 lines of parser per language to maintain and review, in code that
  sees untrusted input (a JWKS can come from a server). Fuzzing and the shared
  vectors are the mitigation, and the parser is in scope for the external
  review.
- The three libraries agree byte for byte on what JSON they accept.
- The limits bound memory and recursion: a 1 MiB input and 32 levels.

## Alternatives considered

- **A JSON library dependency in Java** (Jackson, Gson): a new runtime
  dependency for one feature, against ADR 0022; neither rejects duplicate
  members by default in every API.
- **`encoding/json` with a pre-pass for duplicates in Go:** two parsers that
  must agree on every edge case (escapes, invalid UTF-8) is harder to get right
  than one.
- **`serde_json` with a duplicate-rejecting visitor in Rust:** possible through
  `serde`'s `Deserialize`, but it would make `serde` a direct dependency of the
  tool, still leave strings that cannot be erased, and differ from Java and Go
  in edge cases such as its recursion limit of 128.
