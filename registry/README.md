<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# registry

The algorithm registry: the single source of truth for every suite, extension
and identifier in post.

- [`post-registry.json`](post-registry.json): the registry.
- [`registry.schema.json`](registry.schema.json): its JSON Schema (2020-12).
- [`generators/java/`](generators/java/): the Java generator. The Gradle build
  runs it before compiling the library (`:post:generateRegistry`); the output
  goes to `java/post/build/generated` and is never committed.
- [`generators/go/`](generators/go/): points to the Go generator inside the Go
  module (`go generate` in `/go`).
- [`rust/post-registry-gen`](../rust/post-registry-gen): the Rust generator, a
  workspace member so that `post-envelope`'s drift test can call it; writes
  `rust/post-envelope/src/registry.rs`.

Language constants are generated from the registry and never typed by hand.
The generator also checks what the schema cannot: unique IDs and names per
kind, exactly one default per kind, and a history that ends in the current
state.

Format and rules: [ADR 0019](../adr/0019-registry-file-format.md). Every change
here needs an ADR and a code owner's approval. Identifiers are never reused or
redefined.
