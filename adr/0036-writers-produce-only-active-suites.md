<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0036. Writers produce only Active suites; candidates are tested as test-only entries

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0012, ADR 0023, ADR 0027, ADR 0032, spec sections 7.1, 11.3, 11.4 and 12.2

## Context

Spec v0.1 said two different things about which suites a writer may use.
Section 7.1 required "Active and not test-only (test builds excepted)"; the
lifecycle table in section 11.3 let test builds write Proposed suites. The
Java and Go libraries, written independently, both do something narrower:
writers require Active in every build, and a suite that is test-only or has
an experimental ID needs a switch that only test code can set.

ADR 0027 already met this question for the test-only suite W-0x8001: it is
registered as Active with `test_only: true` rather than Proposed, because a
Proposed suite cannot be read by the upgrade tool and so cannot appear in
vectors. A candidate algorithm (section 11.4) has the same need: it must be
written and read in tests to produce its vectors.

## Decision

- A writer requires every suite it uses (wrap, content and signature) to be
  Active, in every build.
- A suite that is test-only or has an experimental ID (0x8000 to 0xFEFF) is
  written only when a switch that production code cannot reach is set
  (ADR 0023): test builds only.
- Proposed means registered but not usable: no writer produces it and no
  reader policy accepts it. A candidate algorithm is tested the way W-0x8001
  is: an Active, test-only entry with an experimental ID, behind the test
  switch, until it earns a standard ID.
- Re-wrap applies these rules to the new recipients and the signer only. It
  keeps the source's content suite and chunk size whatever their state;
  changing the content suite is re-encrypt (section 12.4).

## Consequences

- The spec, Java and Go agree, and the rule is checked by one predicate in
  each library.
- Section 11.4's process reads: Proposed entry, then an experimental test-only
  entry implemented in two tier 1 languages, then vectors, review, and a
  standard ID.

## Alternatives considered

- **Let test builds write Proposed suites:** needs a second test path in
  every library for a state that no suite has today, and still leaves the
  upgrade tool unable to read such objects.
