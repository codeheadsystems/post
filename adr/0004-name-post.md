<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0004. Name the project and the format post

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0018

## Context

The project, the format, the libraries and the key-schedule labels need one
short name.

## Decision

Settled in the project plan (decision 4); recorded here in Phase 0.

The name is **post**, always written in lower case, including at the start of
a sentence where practical.

- Key-schedule labels start with the ASCII prefix `post/`.
- The wire magic is not the ASCII text "post" (ADR 0018).
- Java: Maven group `com.codeheadsystems`, packages under
  `com.codeheadsystems.post`.
- Go module path and Rust crate name are chosen in Phase 2; the bare name
  `post` may already be taken in those registries.

## Consequences

The name is short and generic, so documentation should say "the post format"
or "post envelope" where it could be confused with the English word.
