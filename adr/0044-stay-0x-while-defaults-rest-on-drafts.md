<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0044. Stay at 0.x while an Active suite rests on an Internet-Draft

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** ADR 0006, 0008, 0009, 0039; spec sections 3 and 11; wrap
  suites W-0x0001, W-0x0002, W-0x0003

## Context

The project plan freezes the format at 1.0 once the upgrade drill passes.
Phase 3 met that condition. But every Active wrap suite uses a KEM that
draft-ietf-hpke-pq-05 defines: 0x0051 (MLKEM1024-P384, through
draft-irtf-cfrg-concrete-hybrid-kems) for W-0x0001 and W-0x0002, and 0x0042
(ML-KEM-1024) for W-0x0003.

On 2026-12-09 the IETF datatracker showed:

- draft-ietf-hpke-pq at -05 (2026-07-06), a working group document not yet
  sent to the IESG, expiring 2027-01-07;
- draft-irtf-cfrg-concrete-hybrid-kems at -04 (2026-07-24), waiting for a
  document shepherd, expiring 2027-01-07;
- draft-ietf-hpke-hpke (RFC 9180bis) at -06, in the RFC Editor queue.

Upstream, `test-vectors.json` in hpkewg/hpke-pq had not changed since
commit `11b5b954` (2026-07-06), the commit post pins. Its KEM code points
are not yet in a published RFC.

Freezing 1.0 means promising that 1.0 objects stay readable and that the
default suites keep their meaning. A draft can still change, and the
registry would then need new suite IDs, so the first 1.0 defaults would
start out deprecated.

## Decision

- post does not freeze 1.0 while any Active suite depends on a document that
  is not a published RFC or a NIST standard. The libraries, the spec and the
  registry stay at 0.x, and writers keep producing `format_major = 0`.
  Format 1 stays a test-only preview (ADR 0039).
- 0.x releases are allowed. Their README and release notes say that the
  format can still change and that objects may need an upgrade.
- Whether to freeze is reconsidered when draft-ietf-hpke-pq and
  draft-irtf-cfrg-concrete-hybrid-kems are published as RFCs, or when the
  maintainer decides otherwise in a superseding ADR. If the published text
  changes the behaviour of a KEM post uses, the changed behaviour gets new
  suite IDs (spec section 3) before 1.0.
- The README lists every document post follows, with its revision and pinned
  vectors, and the manual checks that keep those pins current.

## Consequences

- The 1.0 date depends on the IETF and IRTF schedules, not on our own work.
- External review, the CLI and packaging can go ahead under 0.x. None of
  them waits on the freeze.
- Users get no long-term compatibility promise yet; the upgrade runner is
  their path from one 0.x format to the next.
- Someone has to check upstream status by hand (README, "Upstream checks").
  No CI job does it.

## Alternatives considered

- **Freeze 1.0 on -05 with pinned vectors.** This promises stability for
  suites whose definition we don't control. Rejected for now.
- **Freeze 1.0 on the pure ML-KEM-1024 suite only.** 0x0042 is also assigned
  by the draft; FIPS 203 defines ML-KEM, not its HPKE code point or labels.
  Rejected.
- **A weekly CI job that watches upstream.** The maintainer chose manual
  checks listed in the README.
