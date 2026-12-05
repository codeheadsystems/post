<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0019. Keep the registry as one JSON file with a JSON Schema

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0012, registry/README.md

## Context

One machine-readable registry file is the source of truth for every suite and
extension identifier. Every language generates its constants from it, so it
must be parseable everywhere with little or no dependency, easy to diff and
review, and strict enough to validate in CI.

## Decision

- The registry is **`registry/post-registry.json`**: JSON (RFC 8259), UTF-8,
  LF line endings, two-space indentation, keys in a fixed order, one entry per
  identifier.
- It is validated against **`registry/registry.schema.json`** (JSON Schema
  2020-12) in CI.
- Identifiers are strings of the form `"0x0001"` (exactly four hex digits) so
  that they read the same as in the spec. Kinds are `wrap`, `content`,
  `signature` and `extension`; each kind has its own ID space with the ranges
  `0x0000` reserved, `0x0001`-`0x7FFF` standard, `0x8000`-`0xFEFF`
  experimental (refused by default policy), `0xFF00`-`0xFFFF` private use.
- Each entry records: ID, kind, name, components (for HPKE suites: KEM, KDF,
  AEAD and mode IDs), security class, current lifecycle state with a dated
  history (and, for Withdrawn entries, the reason and advisory), the spec
  version that introduced it, the external documents and revisions it follows
  (for example `draft-ietf-hpke-pq-05`), minimum library versions, the paths
  of its vectors, and free-text notes. The exact schema is fixed in Phase 1.
- JSON has no comments; rationale goes in a `notes` field or an ADR.
- Generators live in `registry/generators/<language>/`. The Java constants are
  generated at build time into the build directory and never committed or
  typed by hand. Generators are build tooling, not library dependencies.
- IDs are never reused or redefined. A behaviour change (for example a draft
  changing on its way to RFC) gets a new ID.

## Consequences

- Go, Python and TypeScript parse it with their standard libraries; Rust and
  Java generators use a build-time JSON parser.
- Reviewers see registry changes as small JSON diffs, each paired with an ADR.

## Alternatives considered

- **TOML** allows comments but has no standard-library parser in Java or Go.
- **YAML** has implicit typing pitfalls and no standard-library parser.
- **Per-language hand-written constants** would drift; ruled out by the plan.
