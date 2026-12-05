<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0018. Start every object with the magic bytes C0 70 6F 0A

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0001, ADR 0004

## Context

Every object starts with a 4-byte magic value followed by `format_major` (u16).
The magic lets tools recognise a post object and must not be plain ASCII text
that collides with common file or protocol prefixes. It should also catch the
usual transport accidents (7-bit stripping, newline translation).

## Decision

The magic is the four bytes **`C0 70 6F 0A`**.

| Byte | Value | Why |
| --- | --- | --- |
| 0 | `0xC0` | Never valid in UTF-8 (an overlong lead byte), so a post object is never valid UTF-8 or ASCII text. The high bit catches 7-bit channels (it would become `0x40`). As an OpenPGP packet header it means tag 0, which RFC 9580 forbids, so OpenPGP tools reject it at once. No common file signature starts with it. |
| 1-2 | `0x70 0x6F` ("po") | Recognisable in a hex dump. |
| 3 | `0x0A` (LF) | Catches LF-to-CRLF and other text-mode newline translation. |

The preamble of a pre-1.0 object is therefore `C0 70 6F 0A 00 00`.

## Consequences

- `file(1)` (libmagic 5.x) classifies objects starting with these bytes as
  plain "data"; no existing signature matches. A libmagic entry can be
  contributed after 1.0.
- The magic never changes. Structural changes are signalled by
  `format_major`.

## Alternatives considered

- **ASCII text such as `post`** collides with text files and gives no
  transport-corruption detection.
- **A PNG-style 8-byte signature** catches more accidents but costs 4 more
  bytes per object; the plan fixes the magic at 4 bytes.
- **Other first bytes** such as `0x89`, `0x1F`, `0xFF`, `0xFE`, `0x30` or `0x80`
  start PNG, gzip, JPEG, byte-order marks, DER (CMS) or Python pickle data.
