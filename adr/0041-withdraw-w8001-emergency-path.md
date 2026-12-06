<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0041. Withdraw W-0x8001 in v0.2 to rehearse the emergency path

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0012, ADR 0027, ADR 0036, project plan decision table, spec section 11.3

## Context

The project plan registers a test-only wrap suite in v0.1 and withdraws it in
v0.2, so that the emergency path (a patch release moving a suite straight to
Withdrawn) is exercised before 1.0. W-0x8001 (MLKEM768-P256, class 3) is that
suite (ADR 0027).

## Decision

- Registry 0.2.0 and spec 0.2 move W-0x8001 from Active to **Withdrawn**,
  dated 2026-12-05, with the reason "emergency-path rehearsal: a
  deliberately weaker test-only suite" and this ADR as the advisory.
- From v0.2, no policy except the upgrade source policy accepts objects with a
  W-0x8001 stanza; writers cannot produce it; the upgrade runner reads such
  objects and flags them for priority upgrade (re-wrap to an Active suite).
- **Fixtures:** vectors and the drill still need W-0x8001 objects, which only
  the generator can make. Test builds gain a switch that lets them write any
  registered suite or format version whatever its state, to produce
  fixtures. Production writers are unchanged (ADR 0036).
- The W-0x8001 known-answer vectors are read under the `upgrade-source`
  policy from v0.2, and a negative vector checks that a W-0x8001 object is a
  `policy` failure under `allow-experimental`.

## Consequences

- The emergency path (registry change, spec patch, vectors, runner
  behaviour) runs end to end in CI through the drill.
- The vectors change for v0.2, together with the spec and every library.

## Alternatives considered

- **Keep W-0x8001 Active until 1.0:** leaves the emergency path untested.
