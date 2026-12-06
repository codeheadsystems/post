<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 3 plan: upgrades, the emergency path and the upgrade drill

- **Date:** 2026-12-05
- **Scope:** the upgrade model of the project plan, which must be rehearsed
  before the format is frozen at 1.0. `docs/prompt.md` covered Phases 0 and 1
  only, so this plan defines Phase 3 from the project plan, the Phase 2
  report's open issues, and the maintainer's decisions of 2026-12-05.

## Decisions taken with the maintainer

- **Format 1 now, test-only** (ADR 0039): format 1 is defined with format 0's
  exact layout; only the version field and the two labels that carry it
  differ. Readers accept it; only test builds (and the drill build of the
  runner) write it until 1.0 makes it the default. This gives the header
  transform a real 0 to 1 case.
- **The upgrade runner is written in Rust** (ADR 0042), as the `post` command
  line tool on top of `post-envelope`.

## What Phase 3 builds

1. **Spec v0.2 and registry 0.2.0:**
   - format versions in the registry, and format 1 (ADR 0039);
   - header transform and re-encrypt, precisely (ADR 0040);
   - W-0x8001 withdrawn through the emergency path (ADR 0041);
   - requirements for any upgrade runner (spec 12.6);
   - vector formats for the new operations.
2. **All three libraries:**
   - format 1 (parse, policy, test-only write);
   - `Upgrader` gains header transform and re-encrypt;
   - registry code generation for format versions;
   - the new vectors, byte for byte where the library can derandomize.
3. **Vectors** (Java generator): format 1 known-answer vectors; transform and
   re-encrypt upgrade vectors; negative vectors for the new failure modes;
   the W-0x8001 vectors updated for its withdrawn state.
4. **Interop matrix:** every library transforms and re-encrypts every
   library's objects, and every library reads the results.
5. **The `post` tool** (Rust, `rust/post-cli`):
   - `post inspect`;
   - `post upgrade plan` (a dry run with counts by format and suite, flagging
     withdrawn suites);
   - `post upgrade run`: idempotent, resumable, verify-before-replace, with
     an append-only audit log.
   - Keys come from JWK Sets (spec 8.4) and a PSK file.
6. **The upgrade drill** (`tools/drill`), in CI:
   - a store of v0.1 objects from all three libraries and the vector
     fixtures, including W-0x8001 objects;
   - a dry run, then the upgrade (re-wrap off the withdrawn suite, header
     transform 0 to 1, re-encrypt where asked), with an interruption and a
     resume;
   - every upgraded object read back by Java, Go and Rust, with the plaintext
     unchanged.

Out of scope: a general `post encrypt` and `post decrypt` CLI (Phase 4), JWK
readers outside Rust, KMS adapters, object stores other than a local
directory, FIPS mode, and freezing 1.0.

## Gate (Phase 3 is done when all of these hold)

- **Spec v0.2** has no TODOs; registry 0.2.0 validates against its schema;
  every new decision has an ADR.
- **Builds are green** in all three languages, and the vectors regenerate
  byte for byte.
- **Vectors:** every library passes every vector, including the new
  known-answer, negative and upgrade vectors. Rust and Java rebuild every
  transform and re-encrypt vector byte for byte.
- **Interop:** the matrix passes with the transform and re-encrypt stages
  for Java, Go and Rust.
- **Runner:**
  - `post upgrade` passes tests for dry run, idempotency (a second run
    changes nothing), resume after an interruption at every stage of one
    object, verify-before-replace (a failed verification leaves the original
    in place), and the audit log.
- **Drill:**
  - `tools/drill/run.py` passes locally and in CI.
  - It ends with no object on a withdrawn suite and every object in
    format 1.
  - Java, Go and Rust read every upgraded object to its original plaintext.
- **Fuzzing:** the parsers still run at least 10 minutes each with no
  findings (they now accept format 1).
- **Independent review** of the new upgrade code and the runner, findings
  fixed or recorded.
- **Report:** what was built, deviations, review outcome, open issues for
  Phase 4.
