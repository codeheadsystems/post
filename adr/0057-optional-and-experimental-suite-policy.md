<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0057. Admit Optional and Experimental suites only by name or by tier switch

- **Status:** Accepted (by the maintainer, 2026-12-12, at Gate 1 of the optional-suites trials); supersedes ADR 0036's Proposed rule for suites with a non-core tier; the requirement that Go gain the trial-suite settings superseded by ADR 0061
- **Date:** 2026-12-11
- **Related:** ADR 0012, ADR 0019, ADR 0023, ADR 0032, ADR 0036, ADR 0055,
  ADR 0056, ADR 0058; spec sections 7.3, 11.1, 11.3, 11.4, 15.2; registry IDs
  W-0x8101, W-0x8103, S-0x0002, S-0x8101, S-0x8102

## Context

The optional-suites trials add five suites: two wrap suites whose KEMs are
not lattice-based (HQC-256 and FrodoKEM-1344, each hybrid with P-384), and
three signature suites (SLH-DSA-SHAKE-256s, MAYO-5, FAEST-256). None may be
read under the default policy. The task defines tiers:

- **Core:** the standard range, Active. Today's suites.
- **Optional, pending standard:** experimental IDs, refused by default; one
  policy switch may admit the whole tier. A suite moves to a new
  standard-range ID once its FIPS or ISO text is final, and objects move
  over by re-wrap. W-0x8101 (HQC) and W-0x8103 (FrodoKEM) are Optional.
- **Experimental:** experimental IDs, admitted only by an allow-list entry
  that names the suite ID. S-0x8101 (MAYO-5) and S-0x8102 (FAEST-256) are
  Experimental. The tier switch never covers them.

Three existing rules do not fit as they are:

1. **Proposed is unusable today.** Spec 11.3 and ADR 0036 make a Proposed
   suite unwritable and unreadable under every policy, including
   `upgrade-source`. ADR 0036's route for a candidate is an Active, test-only
   entry with an experimental ID, as W-0x8001 was. The trials need vectors,
   so something must be writable in test builds and readable by an explicit
   policy.
2. **Active would let S-0x0002 through.** S-0x0002 (SLH-DSA, FIPS 205) is in
   the standard range. If it were Active, the default policy would accept
   it, because the default policy refuses experimental IDs by range, not by
   state. The task says every new suite is refused by default.
3. **`allowExperimental` admits the whole range.** The existing switch
   (named policy `allow-experimental`) accepts every ID from 0x8000 to
   0xFEFF. It would admit S-0x8101 and S-0x8102 without naming them.

Spec 11.4 also says a new algorithm gets an experimental ID first and a
standard ID only later. The task puts SLH-DSA straight into the standard
range, because FIPS 205 is final. This ADR treats that as a deliberate
exception: the algorithm is standardized, and only its use in post is on
trial.

## Decision

**Registry.** Every suite gains a `tier`: `core`, `optional` or
`experimental`. Standard-range suites are `core`. W-0x8001 keeps its entry
unchanged, with tier `core`, because its ID and meaning must not change.
Every suite with tier `optional` or `experimental` must record, in the
registry and the generated constants:

- `upstream`: the specification and the exact revision it follows (name,
  version or date, URL);
- `kats`: each upstream known-answer file used, with its URL and SHA-256;
- `review_date`: when the entry was last reviewed against upstream.

A changed upstream revision is a new suite ID, never an edit (spec section
3). The schema makes these fields required when tier is not `core`.

**Lifecycle.** The trial suites enter as **Proposed**, and Proposed changes
meaning:

| State | Writers | Readers |
| --- | --- | --- |
| Proposed | Test builds only (the ADR 0023 switch) | Refuse, unless the policy admits the suite by name (allow-list) or, for the Optional tier, by the tier switch |

Every other row of the spec 11.3 table is unchanged. This supersedes ADR
0036's "Proposed means registered but not usable" for suites that have a
tier other than `core`, and the Proposed row of spec 11.3 for them. A core
suite in state Proposed stays unusable. A production build can never write a
Proposed suite.

**Policy.** A policy gains two settings:

- `allowSuites`: a set of suite references (`W-0x8101`, `S-0x8101`, ...).
  It is the only way to admit an Experimental-tier suite, and it can also
  admit an Optional-tier suite or S-0x0002.
- `optionalTier`: a boolean that admits every Optional-tier suite (today
  W-0x8101 and W-0x8103). It never admits an Experimental-tier suite or a
  core suite.

A suite named by either setting passes the state check in state Proposed
(in addition to the states the policy already accepts) and passes the
experimental-range check. It must still pass the class check, the
same-class rule and every limit. The range-wide `allowExperimental`
switch keeps its meaning for tier-`core` IDs in the experimental range
(W-0x8001), and no longer admits any suite with tier `optional` or
`experimental`.

Named policies for the vectors (spec 15.2):

| Name | Policy |
| --- | --- |
| `optional-tier` | The default policy, plus `optionalTier`. |
| `allow:<suite>` | The default policy, plus `allowSuites` = {suite}. Example: `allow:S-0x8101`. |
| `upgrade-source+optional-tier` | `upgrade-source`, plus `optionalTier`, for the re-wrap vectors from W-0x8101 and W-0x8103 to W-0x0001. |

The default, `strict`, `cnsa`, `require-signature` and `upgrade-source`
policies admit no trial suite.

**Inspector.** The inspector reports, for every wrap suite and signature
suite whose tier is not `core`: the tier, the state, the pinned upstream
revision and the review date, from the generated registry constants. Spec
7.3 lists these fields. Nothing else about inspection changes, and nothing
it reports is authenticated.

**Writers.** A writer may use a trial suite only in a test build (ADR 0023)
and only if its own policy admits the suite as above. Re-wrap applies the
same rule to the new recipients and the signer (ADR 0036).

## Consequences

- No trial suite can appear in an object written by a production build,
  and no production reader accepts one without a deliberate, named setting.
- The vectors can test exactly the cases the task asks for: refused under
  default policy, an Experimental suite refused under `optional-tier` alone,
  and accepted under `allow:<suite>`.
- Spec 11.3, 7.3 and 15.2 change, and the registry schema gains `tier`,
  `upstream`, `kats` and `review_date`. Existing suites need only
  `tier: core`; no existing object, ID or vector changes meaning.
- Policy gains two settings in every language, and the Inspector two or
  four fields. Go and Rust must follow even where they do not implement the
  trial suites, so that their policies refuse and their inspectors report
  the same way.
- When a suite's standard is final, it gets a new core ID in a minor
  release (spec 11.4 step 6). Objects move to it by re-wrap; the trial ID
  then moves through Deprecated and Retired like any other.
- Revisit if a production user needs an Optional-tier suite before its
  standard is final: that would need writers outside test builds, which
  this ADR does not allow.

## Alternatives considered

- **Active and test-only, as ADR 0036 does for W-0x8001.** Works for the
  experimental-range suites, but an Active S-0x0002 would pass the default
  policy. It would also hide the "pending standard" status in a flag rather
  than in the state.
- **Give S-0x0002 an experimental ID first (spec 11.4).** Keeps 11.4 as
  written, but then FIPS 205 SLH-DSA would need a second ID and a re-wrap of
  every trial object later, for an algorithm that is already a final
  standard. Recommended against; the maintainer may prefer it.
- **Keep `allowExperimental` range-wide and add only the allow-list.**
  Simpler, but then the existing `allow-experimental` policy would admit
  MAYO and FAEST without naming them, which the task forbids.
- **One switch for both tiers.** Forbidden by the task: Experimental suites
  must be admitted one by one.
