<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0046. Check Rust lockfiles against RustSec with cargo-audit in CI

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** ADR 0034, ADR 0037, ADR 0038; `reports/phase4-plan.md` item 4;
  `tools/check-licenses.py`

## Context

The Rust library pins every dependency with `=` and commits its lockfiles
(ADR 0034): `rust/Cargo.lock` for the workspace and `rust/fuzz/Cargo.lock`
for the cargo-fuzz crate, which is outside the workspace. Licenses are
checked by `tools/check-licenses.py` (ADR 0037). Nothing checks the locked
versions against the RustSec advisory database, an open item since Phase 2.

Two tools do:

- **cargo-audit** (RustSec's own, Apache-2.0 OR MIT) reads a `Cargo.lock`
  directly (`--file`), with no configuration, and reports vulnerabilities,
  plus unmaintained, unsound and yanked crates as warnings, which
  `--deny warnings` turns into failures.
- **cargo-deny** (MIT OR Apache-2.0) checks advisories, licenses, bans and
  sources from `cargo metadata`, configured by a `deny.toml`.

When this was written (2026-12-09), cargo-audit 0.23.0 over both lockfiles
reported RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 in
`serde_json` 1.0.154 (fixed in 1.0.157), and `serde`, `serde_core` and
`serde_derive` 1.0.229 as yanked. `serde_json` is a dependency of `post-cli`,
`post-interop`, `post-registry-gen` and the fuzz crate, and a dev-dependency
of `post-envelope`; the published library does not use it at run time.

## Decision

- CI runs **cargo-audit**, pinned to an exact version and installed with
  `cargo install --locked`, in its own workflow
  (`.github/workflows/advisories.yml`). It is a CI tool, not a dependency of
  any crate, so it adds nothing to any lockfile and needs no change to the
  dependency rules.
- It audits both lockfiles: `cargo audit --file Cargo.lock --deny warnings`
  and the same for `fuzz/Cargo.lock`.
- `--deny warnings` makes unmaintained, unsound and yanked crates fail the
  check, not only vulnerabilities: the dependency tree is small (82 crates)
  and every crate in it is security-relevant or close to it.
- The advisory database is fetched fresh on each run, not pinned. The
  workflow runs on pushes to `main`, on pull requests, weekly on a schedule
  (so a new advisory shows up without a code change) and by hand.
- An advisory is fixed by updating the dependency (a routine version bump,
  with the provider conformance and vector tests, ADR 0034). An advisory
  that cannot be fixed and does not apply may be ignored only through an
  `ignore` entry in `rust/.cargo/audit.toml` that names the advisory, with a
  comment saying why it does not apply and when to look again, reviewed like
  any other change.
- Licenses stay with `tools/check-licenses.py`.

## Consequences

- A new advisory can fail CI on a pull request that did not touch Rust; the
  fix is a dependency update, normally from Dependabot.
- The first run fails on the `serde_json` advisories and the yanked `serde`
  crates found above, until those are updated.
- Bumping the pinned cargo-audit version is a manual change to the workflow.
- The audit runs against everything in the lockfiles, including
  dev-dependencies, tools and dependencies for platforms we do not build.
  That can report advisories that do not reach the published crate; they are
  fixed or ignored as above, never silenced wholesale.

## Alternatives considered

- **cargo-deny:** one tool for advisories, licenses, bans and sources, but
  licenses are already checked by `tools/check-licenses.py` and we do not
  need bans or source rules today. It needs a `deny.toml`, and the fuzz
  crate (outside the workspace) needs a second invocation with its own
  manifest either way. cargo-audit does the one job with no configuration.
  We would revisit this if we wanted cargo-deny's ban or source checks.
- **A dependency on `rustsec` in a crate of ours:** puts an auditing library
  and its tree into a lockfile we audit, for no gain over the CLI.
- **Fail only on vulnerabilities:** misses unsound and yanked crates, which
  matter as much in a cryptographic library.
- **Pin the advisory database:** reproducible, but new advisories would
  appear only when someone moved the pin.
