<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0009. Ship a PSK wrap suite using HPKE PSK mode

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** Registry W-0x0002, ADR 0023, reports/phase0-library-survey.md

## Context

A symmetric secret mixed into each wrap keeps an object protected even if
every public-key algorithm in its suite fails. HPKE PSK mode (RFC 9180 section
5.1.2) does this with a standard key schedule; the PSK comes from the key
provider (for example a KMS-held secret).

## Decision

Settled in the project plan (decision 9); recorded here in Phase 0.

**W-0x0002: MLKEM1024-P384, PSK mode** ships in v1: HPKE KEM 0x0051, KDF
0x0002, AEAD 0x0002, mode psk (0x01). The PSK and its identifier come from the
KeyProvider. PSKs shorter than 32 bytes are rejected (RFC 9180 requires at
least 32 bytes of entropy).

How the `psk_id` reaches the recipient is fixed in the Phase 1 spec. The
preferred design adds no wire field: the HPKE `psk_id` is the stanza's key ID,
and a PSK recipient's key ID identifies the pair (public key, PSK).

## Consequences

- Decryption needs both the recipient's private key and the PSK.
- No upstream vectors exist for HPKE PSK mode with post-quantum KEMs. The Phase
  0 survey verified it by composition (the KEM against draft-ietf-hpke-pq-05,
  the PSK key schedule against all RFC 9180 PSK vectors) and by agreement of
  three independent implementations (Bouncy Castle 1.87, Rust `hpke` 0.15.2,
  `hpke-rs` 0.8.1). post's own W-0x0002 vectors become the reference.
- Go's standard library `crypto/hpke` has no PSK mode and does not expose KEM
  encapsulation, so Go cannot build W-0x0002 on it. Resolved by ADR 0026: Go
  implements this suite on standard-library primitives.
