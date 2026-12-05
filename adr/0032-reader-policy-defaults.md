<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0032. Default reader policy: Active and Deprecated, class 5, no experimental suites

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0012, ADR 0027, ADR 0031

## Context

The plan says callers set allowed suites and a minimum security class, and
that the default is Active plus Deprecated. The default minimum class and the
handling of experimental, Retired and Withdrawn suites were open.

## Decision

The default policy:

- accepts suites in state Active or Deprecated;
- refuses experimental IDs (`0x8000`-`0xFEFF`);
- requires security class 5 (NIST category 5) for every suite in the object;
- refuses Retired suites (allowed only with the legacy setting) and Withdrawn
  suites (allowed only for the upgrade tool's source policy);
- does not require a signature, but verifies one whenever the key provider
  holds the signer's verification key.

Presets: `strict` (Active only), `cnsa` (W-0x0003, C-0x0001 and S-0x0001
only) and the upgrade tool's source policy (every known suite in any released
state, experimental allowed). Callers may narrow any limit in ADR 0020, never widen
it.

## Consequences

Every standard v0.1 suite is class 5, so the default class costs nothing now;
a future class 3 standard suite would need an explicit policy.

## Amendment (2026-12-05, before any release)

The first text of this ADR said the upgrade source policy accepts suites "in
any state". That contradicted the lifecycle table (ADR 0012, spec section
11.3), under which the upgrade tool refuses Proposed suites. The upgrade
source policy accepts Active, Deprecated, Retired and Withdrawn suites, not
Proposed ones. Found in the Phase 1 review.
