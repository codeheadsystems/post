<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0042. Build the upgrade runner as the `post` command in Rust

- **Status:** Accepted (language chosen by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0034, ADR 0039, ADR 0040, ADR 0041, spec section 12.6

## Context

The project plan asks for one upgrade runner: idempotent per object and
target, resumable after a crash, with a dry run, verify-before-replace and an
append-only audit log. It is written once, on one library. The maintainer
chose Rust.

## Decision

- **Where:** `rust/post-cli`, a member of the Rust workspace, building the
  binary `post`. It uses `post-envelope`'s public API only. It is not
  published in Phase 3.
- **Commands (Phase 3):**
  - `post inspect FILE...`: the inspector, as JSON lines.
  - `post upgrade plan`: a dry run. It reads only headers and reports, per
    object, the operations needed to reach the target, and counts by format
    version and suite. Objects with a Withdrawn or Retired suite are flagged
    for priority.
  - `post upgrade run`: performs the plan.
- **Store:** a local directory tree. Each regular file is one object; files
  that are not post objects are reported and skipped. A store abstraction
  leaves room for other backends later.
- **Target:** recipients (key IDs), format version, content suite, an optional
  signer, and whether re-encrypt is forced (for a suspected DEK exposure).
  Per object, the runner applies, in this order:
  1. re-encrypt, if the content suite differs or it is forced, which also
     sets recipients and format;
  2. otherwise re-wrap, if the recipient set or a wrap suite differs;
  3. then header transform, if the format version differs.
- **Idempotency:** an object that already matches the target is skipped, so a
  second run changes nothing.
- **Verify before replace:**
  - The new object goes to a temporary file in the same directory.
  - It is read back with a target recipient key, and the SHA-384 of its
    plaintext must equal the source's.
  - It is synced and then renamed over the original (atomic on the same file
    system).
  - A failed verification leaves the original untouched.
- **Resume:** a journal records each object's start and end. After a crash,
  temporary files are removed, and each object in the journal is re-checked
  against the target; the atomic rename means each object is either the old
  or the new version, never a mix.
- **Audit log:** append-only JSON lines, each with the time, the operator, the
  path, the source and new `object_id`, the source and target format and
  suites, the operations, and the result. No plaintext, digest or key
  material is logged.
- **Keys:** a JWK Set (spec 8.4) for recipient and signer keys, and a JSON PSK
  file mapping each PSK recipient's `kid` to its PSK. Both are tool formats
  for local keys; KMS adapters come later.
- **Format 1 for the drill:** `post-envelope` gains a Cargo feature,
  `unstable-format-1`, that lets non-test builds write format 1. It exists
  for the drill and is off by default. Unlike the test-only switches of
  ADR 0023 and ADR 0034, which protect security properties, format 1's gate
  only prevents writing real objects in a format that may change before 1.0
  (ADR 0039), so a clearly named feature is acceptable here. It is removed at
  1.0, when format 1 becomes writable everywhere.

## Consequences

- One runner serves every language's objects; Java and Go objects go through
  it in the drill.
- Rust gains a JWK reader for spec 8.4; Java and Go do not need one yet.

## Alternatives considered

- **Go or Java:** the maintainer preferred Rust.
- **Runner inside each library:** three runners to keep consistent; the
  format guarantees that one runner reads every library's objects.
