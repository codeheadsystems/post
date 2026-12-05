<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0001. Encode headers as custom length-prefixed binary

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0018 (magic), ADR 0020 (size limits)

## Context

The header must be byte-identical in every language, authenticated by a MAC
and an optional signature computed over the raw bytes as read, and parsed
before any authentication succeeds. The parser is therefore attack surface,
and any freedom in the encoding (field order, integer width, optional
fields) is a source of cross-language drift and of malleability.

The options were a custom binary layout, deterministic CBOR (RFC 8949
section 4.2), and Protocol Buffers.

## Decision

Settled in the project plan (decision 1); recorded here in Phase 0.

post headers use a custom binary encoding:

- big-endian, fixed-width unsigned integers (u8, u16, u32); no varints;
- a fixed field order; no optional encodings of the same value, no padding;
- every variable-length field is preceded by a fixed-width length;
- lists either have a count prefix or are bounded by an enclosing length, and
  their entries are in a canonical order defined by the spec;
- exactly one valid encoding exists for any header. A parser rejects any byte
  string that a conforming writer would not produce: duplicate entries,
  out-of-order entries, lengths inconsistent with the suite, trailing bytes,
  and values over the limits in ADR 0020.

The header MAC and the signature are computed over the raw bytes as read. No
implementation re-encodes a header in order to verify it.

## Consequences

- The parser is small and has no third-party dependency in any language.
- Canonical form makes "same header" a byte comparison, which keeps vectors
  and re-wrap reproducible.
- We own a hand-written parser in every language. Fuzzing every parser is
  mandatory (Jazzer for Java, Go native fuzzing, cargo-fuzz for Rust), and
  the negative vectors pin down every rejection rule.
- Evolution happens through suite IDs, extensions and `format_major`, not
  through schema evolution.

## Alternatives considered

- **Deterministic CBOR.** Decoder libraries differ in how strictly they enforce
  deterministic encoding, so every library would still need its own canonical
  check, plus a dependency.
- **Protocol Buffers.** Not canonical (field order, unknown fields, packed and
  unpacked repeated fields), so verification would need re-encoding or extra
  checks, and every language takes a dependency.
