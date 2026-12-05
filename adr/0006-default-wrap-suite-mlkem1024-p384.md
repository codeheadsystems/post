<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0006. Use hybrid MLKEM1024-P384 through HPKE as the default wrap suite

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** Registry W-0x0001, ADR 0022, reports/phase0-library-survey.md

## Context

The default suite must resist harvest-now-decrypt-later, hedge against
erosion of lattice security margins with a different mathematical family,
avoid curves implicated by the December 2026 reading of the NSA advisory, and
use only an IETF-specified combiner.

## Decision

Settled in the project plan (decision 6); recorded here in Phase 0.

The default wrap suite is **W-0x0001: MLKEM1024-P384, base mode**:

| Component | HPKE identifier |
| --- | --- |
| KEM | 0x0051 MLKEM1024-P384 |
| KDF | 0x0002 HKDF-SHA384 |
| AEAD | 0x0002 AES-256-GCM |
| Mode | base (0x00) |

The KDF and AEAD pairing is confirmed against **draft-ietf-hpke-pq-05**
(July 2026, the latest revision on 2026-12-05): its Appendix A.6 publishes
test vectors for exactly this combination. The KEM is the C2PRI construction
of draft-irtf-cfrg-concrete-hybrid-kems-03 (cited by -05; revision -04 is
editorial for this KEM): the shared secret is
`SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.

The registry entry records "draft-ietf-hpke-pq-05". If the draft changes the
behaviour of KEM 0x0051 on its way to RFC, the changed behaviour gets a new
post suite ID; W-0x0001 is never redefined.

## Consequences

- Per recipient: `enc` is 1665 bytes; the public key is 1665 bytes; the
  private key is a 32-byte seed.
- Bouncy Castle 1.87 reproduces the draft's A.6 vectors byte for byte (Phase 0
  survey). Go 1.27 and the Rust `hpke` and `hpke-rs` crates support the KEM.
- P-384 is not a CNSA 2.0 algorithm, so CNSA deployments use W-0x0003
  (ADR 0008).
