<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0062. Record planned write-stop and read-stop dates for suites

- **Status:** Accepted (by the maintainer, 2026-12-31); not yet implemented
- **Date:** 2026-12-31
- **Related:** ADR 0012, 0019, 0032, 0036, 0041, 0061, 0063; spec sections
  11.1, 11.3, 12.6

## Context

NIST now publishes dated status changes per algorithm and per use, on a page
that supersedes the dates in SP 800-131A and IR 8547
([transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines),
last updated 2026-12-30). It separates two uses:

- **Disallowed:** "No longer allowed for the stated purpose."
- **Legacy use:** disallowed for applying new protection, "still allowed for
  processing information that is already protected".

For elliptic-curve key establishment on its own:

| Curve | New key establishment | Recomputing keys |
| --- | --- | --- |
| P-256 | deprecated now, disallowed after 2027-12-31 | deprecated now, legacy use after 2027-12-31 |
| P-384 | deprecated after 2028-12-31, disallowed after 2032-12-31 | deprecated after 2028-12-31, legacy use after 2032-12-31 |

NIST calls the 2032 step "planned", and says it revises the dates. A
disallowed classical scheme may remain one input to an approved composite
with ML-KEM (ADR 0063).

post's states say what is true now. They cannot say when a state is expected
to change, so an operator with a large store cannot plan from the registry.

## Decision

Format versions and suites gain one optional registry object.

```json
"sunset": {
  "write_stop": "2032-12-31",
  "read_stop": "2037-12-31",
  "basis": "why these dates, and who set them",
  "url": "https://...",
  "checked": "2026-12-31"
}
```

(The dates are examples.) Each date is the last day on which the use is
planned to be allowed. Either date may be absent. `basis`, `url` and
`checked` are required.

**Dates are plans, never switches.** No library compares them with a clock,
and no policy depends on them. Behaviour changes only when a release changes
the state. An object must not become unreadable because a date passed or
because a machine's clock is wrong.

**Relation to the five states:**

| State | `write_stop` | `read_stop` | NIST's nearest term |
| --- | --- | --- | --- |
| Proposed | not allowed | not allowed | none |
| Active | the planned move to Deprecated | the planned move to Retired | Acceptable, or NIST's Deprecated |
| Deprecated | past, or brought forward | the planned move to Retired | Legacy use |
| Retired | past | past | Legacy use, behind the legacy setting |
| Withdrawn | ignored | ignored | none: the emergency path has no plan |

**"Deprecated" means different things.** NIST's Deprecated algorithm may still
be used for new protection, at a risk. post's Deprecated suite is not written
at all, which is NIST's "legacy use". Text that cites a NIST date must say
whose term it uses.

**Rules.**

- `read_stop` is at least 12 months after `write_stop`, and the actual move
  still needs two minor releases (ADR 0012).
- Changing a date needs an ADR, like any registry change. A date may move in
  either direction, because NIST's do.
- The dates describe the suite, not its parts. A NIST date for P-384 alone
  does not set a date for a hybrid suite that contains P-384.
- The upgrade source policy keeps reading every released suite after
  `read_stop`.
- `post inspect` and `post upgrade plan` would show the dates. A runner may
  sort by them, after the Withdrawn and Retired objects it already puts
  first.

**No suite gets a date in this ADR.** W-0x0001 and W-0x0002 combine P-384 with
ML-KEM-1024, W-0x0003, S-0x0001 and S-0x0002 have no quantum-vulnerable part,
and W-0x8001 (P-256) is already Withdrawn.

## Consequences

- Operators can plan upgrades from the registry before a state changes.
- The schema, the three generators and the inspectors change. No object and
  no vector changes.
- Someone has to check the dates. `checked` shows how old a date is, and the
  upstream checks in RELEASING.md would gain one line.
- A published date creates an expectation. That is why `basis` is required.

## Alternatives considered

- **Enforce the dates at run time.** Readers would lose data on a date fixed
  years earlier, and a wrong clock would cause an outage.
- **A sixth state for "allowed, but at a risk".** It would match NIST's
  Deprecated, but no reader or writer would behave differently in it.
- **Record NIST's status per primitive.** More precise, but it copies a table
  that NIST maintains, and operators act on suites.
- **Put dates in the release notes only.** Tools cannot read them there.
