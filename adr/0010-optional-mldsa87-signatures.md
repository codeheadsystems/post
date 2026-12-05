<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0010. Offer optional ML-DSA-87 sender signatures

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** Registry S-0x0001, ADR 0025 (proposed placement)

## Context

HPKE with post-quantum KEMs has no authenticated mode (draft-ietf-hpke-pq
section 7.2), so a recipient cannot tell who wrote an object. Some deployments
need sender authenticity.

## Decision

Settled in the project plan (decision 10); recorded here in Phase 0.

- **S-0x0001: ML-DSA-87** (FIPS 204, pure ML-DSA, with a context string) is an
  optional feature in v1. Writers sign only when configured; readers can
  require a signature from a given signer through policy.
- Production signing is hedged (fresh randomness); vector generation uses the
  deterministic test source (ADR 0023).
- Composite signatures (ML-DSA-87 + ECDSA-P384) and SLH-DSA come later as new
  registry entries.

Bouncy Castle 1.87 passes the NIST ACVP ML-DSA-87 keyGen, sigGen (pure,
external interface, with context, deterministic and hedged) and sigVer vectors
(Phase 0 survey).

Where the signature sits and what it covers is **not** settled here: the v0.1
proposal has two weaknesses, described in ADR 0025 (Proposed).

## Consequences

An ML-DSA-87 signature is 4627 bytes and a public key 2592 bytes. Re-wrap
changes the stanzas, so it must either re-sign or drop the signature
(ADR 0025).
