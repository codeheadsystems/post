<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0029. Require canonical order and reject any unknown suite in an object

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0001, ADR 0020

## Context

ADR 0001 requires exactly one valid encoding per header. Recipients and
extensions are sets, so their order needs a rule. The plan also says older
readers "reject stanzas" that use a suite they do not know; whether that
means the stanza or the whole object was open.

## Decision

- **Stanzas** are sorted by key ID in ascending unsigned byte order (a key ID
  that is a prefix of another sorts first). Key IDs within an object are
  pairwise distinct.
- **Extensions** are sorted by extension number in ascending order. Numbers
  within an object are pairwise distinct.
- A parser rejects out-of-order or duplicate entries as malformed.
- An object in which **any** stanza uses an unknown wrap suite is rejected as
  a whole. A reader cannot check the security-class rule for a suite it does
  not know, so it fails closed. New suites therefore roll out expand-then-
  contract (ADR 0012): readers first, then writers.

## Consequences

- Writers sort before encoding; re-wrap output is reproducible.
- A recipient cannot open an object that also addresses a recipient with a
  newer suite until its library knows that suite.
