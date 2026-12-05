<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0003. Ship Java, Go and Rust first; Python, TypeScript and .NET after 1.0

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0002

## Context

Every supported language costs maintenance in every release. The format
cannot freeze until more than one independent implementation agrees on it.

## Decision

Settled in the project plan (decision 3); recorded here in Phase 0.

- **Tier 1:** Java (the reference implementation), Go and Rust. Tier 1
  libraries pass every vector and the interop matrix before any release, and
  ship the upgrade tooling.
- **Tier 2, after 1.0:** Python, TypeScript and .NET. Work on them starts only
  after the format freezes.

## Consequences

- Java leads each phase; Go and Rust follow in Phase 2 and must agree with the
  Java vectors before 1.0.
- Choices in the format layer must be implementable with each tier 1
  platform's crypto (see the survey report for the current gaps).
