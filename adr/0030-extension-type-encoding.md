<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0030. Encode extension types as a critical bit and a 15-bit number

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0019, ADR 0029

## Context

The wire format gives each extension a `type u16 with critical bit`. The
registry's ID ranges (ADR 0019) are defined for 16-bit IDs, which collide with
a critical bit in bit 15.

## Decision

- An extension's `ext_type` (u16) is `critical << 15 | number`, where
  `number` is 15 bits and never 0.
- Extension numbers use their own ranges: `0x0000` reserved; `0x0001`-
  `0x3FFF` standard; `0x4000`-`0x7EFF` experimental; `0x7F00`-`0x7FFF`
  private use.
- The registry fixes each registered extension's criticality. A reader that
  knows an extension rejects it if the critical bit disagrees with the
  registry.
- A reader that does not know an extension number rejects the object if the
  critical bit is set, and otherwise ignores the extension. Re-wrap copies the
  content header, and so every extension, byte for byte.
- v0.1 registers no extensions.

## Consequences

Vectors exercise unknown extensions with private-use numbers (for example
`0x7F01`).
