<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# registry

The algorithm registry: the single source of truth for every suite, extension
and identifier in post.

- `post-registry.json`: the registry (Phase 1).
- `registry.schema.json`: its JSON Schema (Phase 1).
- `generators/<language>/`: code generators. Language constants are generated
  from the registry and never typed by hand.

Format and rules: [ADR 0019](../adr/0019-registry-file-format.md). Every change
here needs an ADR and a code owner's approval. Identifiers are never reused or
redefined.
