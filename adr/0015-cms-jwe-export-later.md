<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0015. Defer CMS and JWE export; never import

- **Status:** Accepted
- **Date:** 2026-12-05

## Context

The same sealed DEK could be rendered as CMS KEMRecipientInfo or a JWE HPKE
recipient without new cryptography. Export is useful for interoperability;
import would make post responsible for other formats' parsing and policies.

## Decision

Settled in the project plan (decision 15); recorded here in Phase 0.

- CMS and JWE export are out of scope for v1. They may come later, as export
  only.
- post never reads or converts JWE, CMS, age, AWS Encryption SDK or Tink
  objects.

## Consequences

The format must not foreclose a later export; nothing in the stanza design
depends on post-only constructions beyond the HPKE `info` and `aad` binding.
