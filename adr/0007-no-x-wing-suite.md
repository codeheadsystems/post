<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0007. Do not define an X-Wing suite

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0006

## Context

X-Wing (ML-KEM-768 + X25519, HPKE 0x647A) has the widest ecosystem support
(age, GCP KMS). post has no interoperability goal with those systems (post
never imports other formats), and X25519 is implicated under the 256-bit
curve reading of the NSA advisory.

## Decision

Settled in the project plan (decision 7); recorded here in Phase 0.

post defines no X-Wing wrap suite. The registry reserves no identifier for it.

## Consequences

Users who need X-Wing interoperability use another tool. If the curve concern
is withdrawn and an interop need appears, a new suite can be proposed through
the normal registry process.
