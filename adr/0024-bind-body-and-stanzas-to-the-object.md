<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0024. Bind the body and the stanzas to the object, not to the header version

- **Status:** Accepted (option A, by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0001, spec/threat-model.md, Phase 3 header transform

## Context

The v0.1 key-schedule proposal binds three things to the header version:

- stanza seal: `info = "post/<major>/stanza" || SHA-384(preamble || content_header)`;
- `K_body = HKDF-SHA-384(DEK, salt = object_id, info = "post/<major>/body" || content_suite_id)`;
- chunk AAD = `SHA-384(preamble || content_header)`.

The upgrade model defines a **header transform** for "a `format_major` change
that keeps body framing": it rewrites the preamble, content header and header
MAC, needs only the DEK, and leaves the body untouched. 1.0 moves
`format_major` from 0 to 1 precisely to exercise it.

These cannot both hold. Changing `format_major` changes `K_body` and the chunk
AAD, so every chunk tag fails and the body must be re-encrypted. It also
changes every stanza's HPKE `info`, so every stanza must be resealed, which
needs every recipient's public key, not only the DEK. Under the proposed key
schedule, 0 to 1 is a full re-encrypt, and the header transform does not
exist.

## Options

**A. Bind the body and stanzas to the object's identity (recommended).**

- Object context: `OC = content_suite_id || object_id || chunk_size_exp`.
- `K_body = HKDF-SHA-384(DEK, salt = object_id, info = "post/body" || content_suite_id)`.
- Chunk AAD = `SHA-384(OC)`.
- Stanza `info = "post/stanza" || SHA-384(OC)`, `aad = key_id` (unchanged).
- `K_hdr = HKDF-SHA-384(DEK, salt = object_id, info = "post/<major>/header")`
  (unchanged); the header MAC still covers every header byte.
- Rule: body framing belongs to the content suite. A future `format_major`
  that changes body framing must use new content suite IDs, never reuse old
  ones.
- Header transform: verify the old MAC, re-encode the preamble and content
  header for the new major (same suite, `object_id` and chunk size), copy the
  stanzas verbatim, compute the new MAC. Needs only the DEK; body untouched.
  This matches the plan's operation table exactly.

**B. Keep the proposed key schedule.** A `format_major` change becomes a
re-encrypt under the same DEK; the header transform is dropped or reserved
for changes that touch neither the preamble nor the content header (there are
none today).

**C. Version-independent body, version-bound stanzas.** The body follows A; the
stanzas keep the full-header binding. A header transform must reseal every
stanza, so it needs the DEK and every recipient's public key: in effect a
re-wrap plus a header rewrite.

## Security analysis of option A

- An attacker without the DEK cannot change any header byte (including
  `format_major` and extensions): the header MAC, keyed from the DEK, fails,
  and it is verified before any plaintext is released.
- A stanza still cannot be moved to another object: `object_id` (32 random
  bytes) is in its `info`.
- The body is still bound to the DEK, `object_id`, the content suite and the
  chunk size; reordering, truncation and cross-object splicing still fail.
- What changes: `format_major` and the extensions are authenticated by the
  header MAC only, not also by the chunk tags and stanza seals. Anyone holding
  the DEK can recompute the header MAC anyway, so this loses nothing against
  recipients; against everyone else the MAC is sufficient.

## Decision

Option A. It replaces the corresponding lines of the v0.1 key-schedule
proposal:

| Item | Proposed for v0.1 | Decided |
| --- | --- | --- |
| Object context `OC` | (none) | `content_suite_id \|\| object_id \|\| chunk_size_exp` |
| Stanza HPKE `info` | `"post/<major>/stanza" \|\| SHA-384(preamble \|\| content_header)` | `"post/stanza" \|\| SHA-384(OC)` |
| `K_body` | `HKDF-SHA-384(DEK, object_id, "post/<major>/body" \|\| content_suite_id)` | `HKDF-SHA-384(DEK, object_id, "post/body" \|\| content_suite_id)` |
| Chunk AAD | `SHA-384(preamble \|\| content_header)` | `SHA-384(OC)` |
| `K_hdr` | `HKDF-SHA-384(DEK, object_id, "post/<major>/header")` | unchanged |
| Header MAC | over every header byte | unchanged |

- Body framing belongs to the content suite. A future `format_major` that
  changes body framing must use new content suite IDs.
- The header transform verifies the old MAC, re-encodes the preamble and
  content header for the new major, copies the stanzas verbatim and computes
  the new MAC. It needs only the DEK and leaves the body untouched.
- The exact byte encodings of the labels and of `OC` are fixed in the Phase 1
  spec.

## Consequences

- The three upgrade operations in the plan (re-wrap, header transform,
  re-encrypt) each have the inputs and outputs the plan's table gives them.
- `format_major` and the extensions are authenticated by the header MAC only;
  the header MAC must be verified before any plaintext is released (already a
  hard rule).
- If the stanza `aad` becomes `wrap_suite_id || key_id` in Phase 1, that is
  independent of this decision.
