<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0064. Let Java callers abort an encrypting stream

- **Status:** Accepted (by the maintainer, 2026-12-31)
- **Date:** 2026-12-31
- **Related:** ADR 0031; spec sections 7.1, 12.4

## Context

In Java, `Encryptor.encrypt(OutputStream)` returns a stream whose `close()`
writes the final chunk and the signature. The documentation showed it in a
try-with-resources statement. If the source of the plaintext fails partway
through, Java calls `close()` while the exception propagates. The stream cannot
tell that the plaintext is incomplete, so it writes a complete object, signed
if a signer is set, that holds only part of the plaintext. Every reader accepts
it.

Re-encrypt already avoids this with an internal `abort()`. Callers could not
reach it. Go and Rust do not have the problem: they finish an object only when
the caller calls `Close()` or `finish()`.

## Decision

- `encrypt(OutputStream)` returns `EncryptingOutputStream`, now a public class
  with a public `abort()`.
- `abort()` writes no final chunk and no signature, and erases the keys. What
  was written is not a complete object, and no reader accepts it. A later
  `close()` only closes the sink.
- After a failed write or flush the stream never completes the object. `close()` closes
  the sink and throws, so that a caller who ignored the failure does not
  take the object for a complete one.
- The documentation shows `abort()` inside the try block. `close()` runs
  before an outer `catch`, where it would be too late.

## Consequences

- Code compiled against 0.2 must be recompiled, because the return type is part
  of the method's binary signature. Source code does not need to change.
- Code that keeps the old pattern still has the problem. The changelog says so.
- The wire format and the vectors do not change.

## Alternatives considered

- **Require `finish()` before `close()`,** as in Rust. It is safer by default,
  but every existing caller that only closes the stream would silently write
  incomplete objects.
- **Only correct the documentation.** Without `abort()`, a caller has no way to
  stop cleanly and erase the keys.
