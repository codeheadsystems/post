<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0002. Build a native library per language

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0003, reports/phase0-library-survey.md

## Context

post must run in several ecosystems. A single core with bindings (for example a
Rust core exposed through FFI and WASM) means one parser and one key schedule,
but it adds FFI, packaging and memory-safety boundaries in every host
language and closes platform FIPS paths such as JCA providers. Native
libraries keep each platform's crypto and FIPS story, at the cost of several
implementations that could drift.

## Decision

Settled in the project plan (decision 2); recorded here in Phase 0.

Each supported language gets a native library that calls its platform's
vetted crypto providers. A Rust core with bindings is the fallback only for a
language whose platform lacks post-quantum HPKE.

Drift is controlled by the shared vectors, a CI interop matrix (every library
encrypts a corpus that every other library decrypts) and fuzzing of every
parser.

## Consequences

- The format layer (parser, key schedule, chunking, policy) is written once per
  language, so it must stay small.
- Platform gaps are handled per suite. The Phase 0 survey found that Go's
  standard library has the HPKE KEMs post needs but no HPKE PSK mode; how Go
  supports W-0x0002 is a Phase 2 decision (see the survey report).
- FIPS-validated providers stay reachable on each platform (ADR 0014).
