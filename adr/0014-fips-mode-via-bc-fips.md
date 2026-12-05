<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0014. Offer a FIPS-only mode in Java once bc-fips covers ML-KEM

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0022, reports/phase0-library-survey.md

## Context

Some deployments need FIPS 140-3 validated cryptography. Bouncy Castle's FIPS
line (bc-fips) is the natural Java backend, but it must cover ML-KEM first.

## Decision

Settled in the project plan (decision 14); recorded here in Phase 0.

A FIPS-only mode will be a Java setting backed by bc-fips, once bc-fips covers
ML-KEM. Until then the mode is not offered.

**Phase 0 finding:** the latest bc-fips on Maven Central (2.1.3) contains no
ML-KEM, ML-DSA or HPKE classes. The mode is therefore not offered in v0.1.

To keep the door open, the Java library reaches every primitive through one
internal seam, so a bc-fips backend can replace the Bouncy Castle lightweight
API without touching the format layer.

## Consequences

bc-fips does not expose Bouncy Castle's lightweight HPKE API. A FIPS backend
may have to run the RFC 9180 key schedule over FIPS-approved KEM, KDF and AEAD
APIs. That is acceptable only if it reproduces the draft and RFC 9180 vectors
byte for byte (hard rule: no home-made constructions).
