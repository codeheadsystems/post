<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0005. License everything under MIT, with SPDX headers in every file

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0016, REUSE.toml

## Context

The code, the specification, the registry and the vectors are one product and
should be reusable under one permissive license. Machine-readable license
information makes compliance checks easy for downstream users.

## Decision

Settled in the project plan (decision 5); recorded here in Phase 0.

- Code, specification, registry and vectors are licensed under the MIT
  license (`LICENSE`).
<!-- REUSE-IgnoreStart -->
- Every file carries SPDX headers in a comment, following the REUSE
  specification:
  `SPDX-FileCopyrightText: <year> The post authors` and
  `SPDX-License-Identifier: MIT`.
<!-- REUSE-IgnoreEnd -->
- Files that cannot carry a comment (JSON, binary fixtures) are covered by
  annotations in `REUSE.toml`. The Gradle wrapper keeps its own Apache-2.0
  license, also annotated there.
- Third-party test vectors vendored for provider checks keep their original
  license and are annotated in `REUSE.toml` with their source.
- Copyright is held by "The post authors": contributors keep the copyright in
  their contributions and license them under MIT through the DCO sign-off.

## Consequences

- MIT carries no explicit patent grant. Many Rust projects dual-license
  `MIT OR Apache-2.0` for that reason; post stays MIT-only by decision.
- Every new file type needs either a comment header or a `REUSE.toml` entry.
  A `reuse lint` check can be added to CI.
