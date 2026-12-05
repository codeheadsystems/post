<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0017. Build post rather than adopt Tink, and borrow from it

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

Tink is mature and multi-language, but in December 2026 it does not name the
algorithm in its ciphertext (a 5-byte unauthenticated prefix), its KMS
envelope has one recipient per object, re-encryption of stored data is left
to the caller, and its post-quantum HPKE default is X-Wing.

## Decision

Settled in the project plan (decision 17); recorded here in Phase 0.

post is built as its own format. It borrows three practices from Tink:

- **Keyset model** for recipient keys: one primary key, older keys kept for
  decryption only, a key ID on every output.
- **Cross-language test discipline:** shared vectors and Wycheproof-style
  negative cases in every language.
- **Misuse-resistant API:** no raw nonces or keys in the public surface; one
  safe default per operation.

## Consequences

post carries the maintenance of every library and needs external review before
1.0. Adopting Tink would become the better call if multi-recipient
post-quantum objects and Rust or TypeScript libraries stopped being
requirements.
