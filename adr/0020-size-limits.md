<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0020. Set hard size limits for every variable-length field

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0001, ADR 0011, spec/threat-model.md (T7)

## Context

The header is parsed before anything is authenticated, so every length and
count an attacker controls must have a documented upper bound. Limits also
bound memory and CPU before the first MAC check.

## Decision

A conforming parser rejects an object that exceeds any of these limits. A
reader's policy may set lower limits, never higher ones.

| Item | Limit | Notes |
| --- | --- | --- |
| `format_major` | known values only | 0 before 1.0 |
| Recipients per object | 1 to 64 | 64 hybrid stanzas are about 126 KB |
| Key ID length | 1 to 255 bytes | post key IDs are fixed-length thumbprints; longer IDs are for future key-provider types |
| `enc` length | exactly the wrap suite's `Nenc` | 1665 (W-0x0001, W-0x0002), 1568 (W-0x0003) |
| Sealed DEK length | exactly 32 + the HPKE AEAD's `Nt` | 48 bytes for every v0.1 suite |
| Extensions per object | 0 to 32 | strictly increasing type, so no duplicates |
| Extension value length | 0 to 4096 bytes | |
| Signer key ID length | 1 to 255 bytes | |
| Signature length | exactly the signature suite's size | 4627 bytes for ML-DSA-87 |
| Header size (preamble through the header MAC) | at most 262,144 bytes (256 KiB) | with the limits above the largest valid header is about 258,000 bytes; the cap lets readers bound buffering before parsing |
| `chunk_size_exp` | 12 to 20 | ADR 0011 |
| Chunks per object | at most 2^32 | caps AES-GCM invocations per body key at 2^32; the largest object is 2^32 chunks (4 PiB at 1 MiB chunks) |
| PSK length | at least 32 bytes | RFC 9180 section 5.1.2; not on the wire |

Field widths (u8, u16, u32) for each length are fixed in the Phase 1 spec.
Exceeding a limit is a parse failure reported with the same uniform error as
any other malformed header.

## Consequences

- Limits are part of the format: raising one is a spec change and may need a
  new `format_major`.
- Every limit gets a negative vector at the boundary (limit + 1) and a
  positive vector at the limit where that is practical.
