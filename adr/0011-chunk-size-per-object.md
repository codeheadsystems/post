<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0011. Choose the chunk size per object from a fixed set

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0020

## Context

The body is encrypted in chunks so that it can be streamed. Small chunks cost
a 16-byte tag each; large chunks force a reader to buffer a whole chunk before
its tag verifies (plaintext is never released unverified).

## Decision

Settled in the project plan (decision 11); recorded here in Phase 0.

- The content header carries `chunk_size_exp` (u8). The chunk size is
  `2^chunk_size_exp` bytes of plaintext.
- Allowed values: **12 to 20 inclusive** (4 KiB to 1 MiB). Every other value is
  rejected.
- Writers default to **16 (64 KiB)**.
- A reader's policy may set a lower maximum (to bound memory) but never a
  higher one.

## Consequences

- Tag overhead ranges from 0.4% (4 KiB) to 0.0015% (1 MiB).
- A reader buffers at most 1 MiB plus one tag per stream.
- The exponent is bound into the body's authenticated data, so changing it
  breaks every chunk tag.
