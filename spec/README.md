<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# spec

The post specification and supporting documents.

- [`threat-model.md`](threat-model.md): what post defends against, and what it does not.
- [`post.md`](post.md): the specification, v0.1: wire format, key schedule,
  processing rules, keys, registry and policy, upgrades, conformance.

The specification must be precise enough to build a conforming library without
reading any library's code. Changes here need a code owner's approval and, for
anything normative, a matching change in the reference library in the same
commit.
