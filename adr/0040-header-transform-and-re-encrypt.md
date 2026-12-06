<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0040. Define the header transform and re-encrypt precisely

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0024, ADR 0025, ADR 0036, ADR 0039, spec sections 12.3 and 12.4

## Context

Spec v0.1 sketched the header transform and re-encrypt but left their rules
open: which writer rules apply, what happens to signatures and extensions,
whether a transform may target the same version, and how the output behaves
when the source fails part-way.

## Decision

### Header transform

- Input: a source object, a target `format_major`, and optionally a signer.
- The source is read and fully authenticated with the source policy
  (spec 7.2), including every chunk and any verifiable signature.
- The target must differ from the source's version and must be writable
  (ADR 0036, ADR 0039). The writer rules apply to the target version and the
  signer only; wrap suites and the content suite are kept whatever their
  state (re-wrap or re-encrypt change those).
- Output: a new preamble with the target version; the content header
  (including every extension) and the stanzas copied byte for byte; a new
  signature declaration (the signer's, or unsigned); a header MAC with K_hdr
  for the target version; every body chunk copied byte for byte; a new
  footer signature with the target version's context when signed. An
  existing signature cannot be kept, because the header changes.
- Needs: the DEK (from one recipient key). No randomness except the
  signature's.

### Re-encrypt

- Input: a source object, new recipients, optionally a signer, a content
  suite, a chunk size and a target format version.
- The source is read with the source policy. The output is a new object
  written exactly as encryption writes one (spec 7.1), with a fresh DEK and
  `object_id`, under every writer rule.
- The source's extensions (registered and unknown non-critical ones) are
  copied into the new content header in the same order, as raw entries, so
  metadata travels with the content as it does through re-wrap.
- The new object's final chunk is written only after the source's final
  chunk and any verified signature have verified. If the source fails, the
  output has no final chunk and no reader accepts it.

### Both

- If an operation fails, its output is incomplete and must be discarded.
- Re-wrap, transform and re-encrypt compose: an upgrade runner applies them
  in turn and verifies the result (spec 12.6).

## Consequences

- Transform vectors are fully deterministic except for the signature
  randomness, so every library that can derandomize signing rebuilds them.
- Re-encrypt vectors record a new DEK, `object_id` and `ikmE`, like
  known-answer vectors.

## Alternatives considered

- **Transform that also re-wraps:** one pass instead of two, but it mixes two
  operations whose failure modes and key needs differ.
- **Dropping extensions on re-encrypt:** loses metadata the writer put on the
  object; copying matches re-wrap.
