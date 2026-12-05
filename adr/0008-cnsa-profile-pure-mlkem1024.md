<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0008. Ship a CNSA 2.0 profile with pure ML-KEM-1024

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** Registry W-0x0003, ADR 0006

## Context

CNSA 2.0 requires ML-KEM-1024, AES-256, SHA-384 or SHA-512 and ML-DSA-87 for
national security systems; the hybrid default uses P-384, which CNSA 2.0 does
not list.

## Decision

Settled in the project plan (decision 8); recorded here in Phase 0.

**W-0x0003: ML-KEM-1024, base mode** ships in v1:

| Component | HPKE identifier |
| --- | --- |
| KEM | 0x0042 ML-KEM-1024 |
| KDF | 0x0002 HKDF-SHA384 |
| AEAD | 0x0002 AES-256-GCM |
| Mode | base (0x00) |

The pairing is confirmed against draft-ietf-hpke-pq-05 Appendix A.3, which
publishes vectors for exactly this combination. The private key is the 64-byte
`(d, z)` seed; `DeriveKeyPair` uses `SHAKE256.LabeledDerive` as the draft
specifies.

The **CNSA profile** is a policy preset (Phase 1) that allows only W-0x0003,
C-0x0001 and, when signatures are used, S-0x0001.

## Consequences

- W-0x0003 has no classical hedge against lattice cryptanalysis; it exists for
  compliance, not as a general alternative to W-0x0001.
- W-0x0001 and W-0x0003 provide the same post-quantum security category
  (NIST category 5), so they may appear together in one object (security
  classes are defined in the Phase 1 registry).
