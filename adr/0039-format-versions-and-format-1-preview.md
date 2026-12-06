<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0039. Register format versions, and define format 1 as a test-only preview of 1.0

- **Status:** Accepted (by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0018, ADR 0024, ADR 0036, ADR 0040, spec sections 5.3, 6.1, 11 and 12.3

## Context

Objects carry `format_major`. Pre-1.0 objects use 0, and the project plan
freezes `format_major = 1` at 1.0 so that the header transform (spec 12.3)
has a real case. Phase 3 must rehearse that transform before 1.0, but only
format 0 exists, and the registry has no entry for format versions at all, so
libraries hard-code "0".

The maintainer chose to define format 1 now as a test-only preview, rather
than testing the transform as 0 to 0 or deferring it to 1.0.

## Decision

- The registry gains a `format_versions` list. Each entry has `major`,
  `state`, `test_only`, `history` and `notes`, with the same lifecycle as
  suites. Libraries generate their format constants from it.
- **Format 0:** Active. Writers produce it.
- **Format 1:** Active and test-only. Its layout is format 0's, byte for byte;
  the only differences are the `format_major` field and the two labels that
  carry the version, `"post/1/header"` (K_hdr) and `"post/1/signature"`
  (signature context). Everything bound to the object context (stanzas,
  body) is identical, as ADR 0024 intended.
- **Writers:** the writer rules (ADR 0036) apply to the format version as to
  suites. Format 1 is written only by test builds, the vector generators, and
  a runner built for the drill (ADR 0042).
- **Readers:** every reader accepts both formats; the policy checks a
  format's state as it checks a suite's (default: Active or Deprecated).
  Readers need no test-only gate: the gate on writers exists so that no real
  object is written in a format that may still change before 1.0, which is a
  compatibility concern, not a security one.
- **At 1.0:** format 1 stops being test-only and becomes the default; format 0
  becomes Deprecated, and 0.x objects are brought forward with the header
  transform. If format 1 has to change before 1.0, it changes in place (no
  real objects exist), with an ADR.

## Consequences

- The header transform, its vectors and the drill run a true 0 to 1 transform
  now, including the label change.
- Every library gains format-version constants, a format check in the
  policy, and a test-only switch for writing format 1.
- A pre-1.0 reader that meets a 1.0 object of a changed format 1 fails with a
  format or authentication error, which is the intended failure mode.

## Alternatives considered

- **Transform within format 0:** exercises the code path but not the label
  change, the one thing that differs between versions.
- **Defer the header transform to 1.0:** the plan requires the drill before
  the freeze.
- **Refuse format 1 in default readers:** adds a policy switch for no
  security gain.
