<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Phase 3 report: upgrades, the emergency path and the upgrade drill

- **Date:** 2026-12-06
- **Scope:** `reports/phase3-plan.md`: spec v0.2, the header transform and
  re-encrypt in all three libraries, the W-0x8001 withdrawal, the `post`
  upgrade runner, and the upgrade drill. Commits after the Phase 2 CI fix
  (685be47), none pushed and none signed off.

## Gate

| Gate item | Status | Evidence |
| --- | --- | --- |
| Spec v0.2, registry 0.2.0, ADRs | PASS | Spec v0.2 has no TODOs; registry 0.2.0 validates against its schema (`check-jsonschema`); ADRs 0039 to 0043 record every new decision |
| Builds green, vectors byte-identical | PASS | Java: 112 tests (VectorTest 79, RoundTripTest 23, ProviderConformanceTest 7, ProviderPinTest 2, VectorsUpToDateTest 1). Go: 35 tests, 131 subtests, also under `-race`. Rust: 66 workspace tests, 27 `post` tests with `unstable-format-1`, and the 1.88 minimum version. Vectors regenerate byte for byte in a fresh JVM |
| Vectors | PASS | `kat.json` 17, `negative.json` 47 (24 format, 17 authentication, 4 policy, 2 key-unavailable), `upgrade.json` 14 (5 re-wrap, 6 transform, 3 re-encrypt). Every library passes every vector. Java and Rust rebuild every transform and re-encrypt vector byte for byte; Go rebuilds the ones whose randomness it controls (ADR 0033) |
| Interop | PASS | `tools/interop/run.py`, Java, Go and Rust: encrypt 3×3×11; re-wrap 9 pairs × 3 readers × 4; transform 9 × 3 × 4; re-encrypt 9 × 3 × 3. All pass |
| Runner | PASS | 27 integration and unit tests in `rust/post-cli`: dry run, idempotency, resume after an interruption at every stage, verify-before-replace (a failed verification, and a result with other plaintext, leave the original), the audit log, permissions, hard links, the lock, an object changed before the rename, unknown options, damaged objects, and re-signing rules |
| Drill | PASS | `tools/drill/run.py`: 48 objects (each library's interop corpus and the 15 format-0 known-answer objects, one on W-0x8001) upgraded through two interrupted runs and a resume to format 1 for two recipients, signed; a second run changes nothing; a forced re-encrypt renews 15 object IDs; no W-0x8001 remains; Java, Go and Rust read every object to its original plaintext with the signature required; the audit log has every upgrade and no digest. Runs in CI |
| Fuzzing | PASS | On the final parsers (which accept format 1), no findings: Java header parser 601 s, 113,025,364 executions; Go `FuzzHeaderParser` 10 min, 61,385,130, and `FuzzBodyReader` 3 min, 1,757,497; Rust `header_parser` 611 s, 46,714,739, and `body_reader` 181 s, 121,439 (after the plaintext-erasure change) |
| Independent review | PASS | Two reviews (the runner; the library upgrade code); findings below, all fixed or decided |
| Report | this document | |

## What was built

- **Spec v0.2** (`spec/post.md`):
  - format versions as registry entries with a lifecycle;
  - format 1 as a test-only preview of 1.0, with format 0's layout and its own
    labels (5.12, 6.1);
  - the header transform and re-encrypt, precisely (12.3, 12.4);
  - W-0x8001 withdrawn through the emergency path (11.3);
  - requirements for upgrade runners (12.6), and the re-signing rule (12.2);
  - vector formats for the new operations (15.1).
- **Registry 0.2.0:** `format_versions`, W-0x8001 Withdrawn with reason and
  advisory; generators in all three languages emit format constants, and
  nothing hard-codes format 0 any more.
- **Libraries (Java, Go, Rust):**
  - format versions in the parser and policy;
  - format 1 writable only through test switches (Rust also through the
    `unstable-format-1` feature, for the runner);
  - `transform` and `reencrypt`, streaming, never completing an output before
    the source has authenticated;
  - test switches that write any registered suite or format for fixtures
    (ADR 0041);
  - the re-signing rule (ADR 0043).
- **Vectors** (Java generator): format-1 known-answer vectors; transform
  0 to 1 and 1 to 0, re-wrap of format-1 sources, re-encrypt; negative vectors
  for format 2, a format-1 object MACed with the format 0 label, a signature
  with the old context, and W-0x8001 under `allow-experimental`.
- **Interop:** transform, re-encrypt and digest commands in every tool, and
  stages for every upgrade operation in `run.py`.
- **`post`** (`rust/post-cli`, ADR 0042):
  - `post inspect`, `post upgrade plan` and `post upgrade run` over a directory
    store;
  - keys from a JWK Set (spec 8.4) and a PSK file;
  - a journal and a lock, verify-before-replace, an append-only audit log, and
    priority for withdrawn suites.
- **The drill** (`tools/drill/run.py`) and CI jobs for the drill and the
  runner's format 1 paths.

## Spec defects found while building

From building Go and Rust from the spec (none changed the wire format or the
vectors), all fixed in the spec:

1. The source policy is the caller's, by default the upgrade source policy
   (12.2 to 12.4).
2. A transform to the source's own version is a usage error, before anything
   is written (12.3).
3. Re-wrap keeps the format version whatever its state (12.2).
4. Format versions take the state check only, with no allowed-set (11.3).
5. "Matches the target" defined for runners; a chunk size change needs
   re-encrypt; a runner never drops a signature silently (12.6).
6. The labels format-1 vectors use, and the inputs of transform vectors
   (15.1).

## Independent reviews

**The runner** (two high, four medium, several low; all fixed except the
items under open issues):

- High: a signature the runner could not check was replaced by the runner's
  own. Now a signed source that is re-signed is read under a policy that
  requires its signature; a dropped signature is reported as verified or not.
- High: stray-file cleanup deleted any file whose name contained the
  temporary marker, including real objects. Now only the runner's exact
  temporary pattern is removed.
- Medium: replaced objects lost their mode and owner, and hard links were
  split. Now mode and owner are kept, and hard-linked objects are refused.
- Medium: no lock, and no check that an object was unchanged before the
  rename. Now a lock file serializes runs, and an object's identity (device,
  inode, size, mtime, links) must be unchanged before the rename.
- Medium: unknown options were accepted silently; damaged post objects were
  reported as "not post" with exit 0. Both now fail.
- Low: temporaries are created exclusively and privately; a directory fsync
  failure is reported; duplicate PSK file entries are rejected; key material
  is held in zeroizing buffers.

**The library upgrade code** (one medium, four low):

- Medium: all three libraries re-signed a source whose signature they could
  not verify. **The maintainer decided** (2026-12-06) that the libraries
  refuse this unless the caller opts in (ADR 0043); implemented and tested in
  all three, spec 12.2 to 12.4 updated.
- Low: Rust did not erase plaintext buffers in the upgrade paths (now erased,
  as in Java and Go); Java skipped erasure on two write-failure paths (fixed);
  no vector had a format-1 source (four vectors added: transform 1 to 0 and
  re-wrap of format 1, signed and unsigned); Rust's `unstable-format-1`
  feature reaches `post-envelope` in workspace builds through `post-interop`
  (the runner re-checks its own feature; recorded below).

## Deviations from the plan, and why

- **Rust and Java re-encrypt APIs** take a configured `Encryptor` as the
  target, so the writer rules apply exactly as for encryption; Go takes the
  same options as its Encryptor. The vectors pin the bytes, not the API.
- **The runner's hidden test options** (`--test-stop`, `--test-corrupt`,
  `--test-substitute`, `--test-touch-source`) ship in the binary. They can
  only stop a run early or make an object fail verification; they cannot put
  an unverified object in place.
- **The runner's lock** is a lock file, not `flock`: `File::lock` needs Rust
  1.89 (above the 1.88 minimum) and libc `flock` would need `unsafe`, which the
  crate forbids.
- **Plaintext erasure in Rust** now matches Java and Go (it was not in the
  plan).

## Open issues for Phase 4

- **Freezing 1.0:** format 1 becomes the default and format 0 Deprecated;
  `unstable-format-1` and the test-only gate on format 1 go away.
- **Runner limits:**
  - single process, local directory stores only;
  - each object is read twice (source digest, then verification);
  - the lock relies on every writer using `post`, and stale-lock detection
    works only on Linux and the same host;
  - extended attributes and ACLs are not copied;
  - a write by another process between the final identity check and the
    rename is still lost.
- **A general CLI** (`post encrypt`, `post decrypt`), and JWK readers in Java
  and Go.
- **Rust feature unification:** in workspace builds `post-interop` turns on
  `unstable-format-1` for `post-envelope`; a CI check that a default `post`
  build refuses `--format 1` would make that explicit.
- **Go's interop tool** can be installed with `go install` (Go's `internal`
  rule restricts imports, not installs) and writes format 1 through its
  preview hook. It is a test tool; moving it to a separate module would
  remove the possibility.
- **CI** has not yet run the Phase 3 jobs; the first push will.
- From earlier phases, still open: Go sender-side known-answer checks for its
  `crypto/hpke` suites, external review of Go's W-0x0002 code (ADR 0026), the
  index ≥ 2^32 branches, RustSec advisories in CI, draft-ietf-hpke-pq-05
  expiring on 2027-01-07, packaging and SBOMs.
