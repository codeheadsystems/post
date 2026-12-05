<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0027. Use MLKEM768-P256 for the test-only wrap suite W-0x8001

- **Status:** Accepted (by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0012, ADR 0019, ADR 0023, reports/phase0-library-survey.md

## Context

v0.1 ships a test-only wrap suite so that re-wrap and the emergency
withdrawal path run in CI before 1.0: v0.1 re-wraps away from it, and v0.2
withdraws it. The plan left the choice of HPKE suite open.

## Decision

**W-0x8001: MLKEM768-P256, base mode, test only.**

| Component | HPKE identifier |
| --- | --- |
| KEM | 0x0050 MLKEM768-P256 |
| KDF | 0x0001 HKDF-SHA256 |
| AEAD | 0x0001 AES-128-GCM |
| Mode | base (0x00) |

- It is deliberately weaker than the v0.1 standard suites: security class 3
  (ML-KEM-768 is NIST category 3), a P-256 classical half, and a 128-bit
  AES key for the DEK wrap. It is still post-quantum.
- The ID is in the experimental range, so default reader policy refuses it.
- Registry state: Active, with `test_only: true`. Writers produce it only in
  test builds, through the same test-only hook as deterministic randomness
  (ADR 0023). Readers and the upgrade tool accept it only when their policy
  explicitly allows experimental suites.
- v0.2 moves it to Withdrawn through the emergency path, as a rehearsal.

Why weaker on purpose:

1. Re-wrap from a weaker suite to the default is the realistic upgrade, and
   withdrawing a suite whose classical half uses an implicated curve is the
   realistic emergency.
2. The "mixed security classes" negative vector needs a registered suite of a
   different class; every standard v0.1 suite is class 5.
3. Every parameter differs from the default (`enc` 1153 bytes instead of
   1665, SHA-256 instead of SHA-384, a 16-byte instead of a 32-byte AEAD key),
   so re-wrapping it exposes code that hard-codes the default's sizes.

draft-ietf-hpke-pq-05 Appendix A.4 publishes vectors for exactly this
combination, and Bouncy Castle 1.87 reproduces them byte for byte. Go 1.27 and
the Rust `hpke` crate support the KEM.

## Alternatives considered

- **ML-KEM-768 (0x0041), HKDF-SHA256, AES-128-GCM:** also class 3 with draft
  vectors (A.2), and no P-256. It repeats the pure ML-KEM path that W-0x0003
  already covers, and loses the curve-withdrawal rehearsal.
- **A class 5 test suite:** no draft vectors exist for the other class 5
  combinations Bouncy Castle supports, and it would not exercise the
  mixed-class rule.
