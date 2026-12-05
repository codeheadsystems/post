<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0031. Report every failure as one of four uniform error types

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** spec/threat-model.md (T7, T14)

## Context

Hard rule: every parse or authentication failure maps to a small set of error
types that leak nothing about which check failed. Callers still need to tell
"this is not a valid object" from "my policy refuses it" from "I have no key"
from "it was tampered with".

## Decision

Four error types. In Java each is a subclass of a sealed `PostException`,
which extends `IOException`.

| Type | Vector name | Raised when |
| --- | --- | --- |
| `PostFormatException` | `format` | The bytes are not a valid post object: bad magic, unknown `format_major`, unknown suite or critical extension, any structural, ordering, duplicate, length or limit violation in the header. |
| `PostPolicyException` | `policy` | The object is well formed but the reader's policy refuses it: suite state or experimental range not allowed, suite not in the allowed set, below the minimum security class, stanzas of different security classes, or a required signature absent. |
| `PostKeyUnavailableException` | `key-unavailable` | No stanza names a key the key provider holds, or a needed PSK or required verification key is missing. Key IDs are public, so this leaks nothing new. |
| `PostAuthenticationException` | `authentication` | Any cryptographic check fails, or the body is malformed: stanza open, header MAC, chunk tag, truncation, extra or missing chunks, trailing bytes, an empty final chunk after other chunks, or the signature. |

- Each type has one fixed message and no cause, and is created at the public
  API boundary, so neither the message nor the stack trace says which check
  failed. Provider exceptions are caught and mapped.
- Mixed security classes are a policy error even though no policy can allow
  them: the object is well formed, and the rule is about what readers accept.
- Configuration mistakes by the caller (for example asking a writer for a
  Deprecated suite) are ordinary `IllegalArgumentException`s, not
  `PostException`s.

## Consequences

Negative vectors name the expected type; every library must map its failures
to the same four.
