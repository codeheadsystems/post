<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0012. Keep suites Deprecated for at least 2 minor releases and 12 months

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** SECURITY.md, ADR 0019

## Context

Users need time to upgrade stored objects before readers stop accepting a
suite, but a broken algorithm cannot wait for a schedule.

## Decision

Settled in the project plan (decision 12); recorded here in Phase 0.

- A suite stays **Deprecated** for at least two minor spec releases **and** at
  least 12 months before it becomes **Retired**.
- **Emergency path:** a patch release may move an Active suite straight to
  **Withdrawn**. The registry records the reason, the date and the advisory.
- Rollout is expand, then contract: ship readers that accept the new suite,
  switch writers, run the upgrade job, then deprecate the old suite.
- The upgrade tool reads every suite ever released, including Retired and
  Withdrawn ones, through a separate legacy module.

## Consequences

- v0.2 withdraws the test-only suite W-0x8001 through the emergency path, so the
  path is rehearsed in CI before 1.0.
- The registry must carry dated state history for every entry (ADR 0019).
