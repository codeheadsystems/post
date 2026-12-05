<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0013. Identify recipients by raw public key and a thumbprint-style key ID

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0020, spec/threat-model.md (T8)

## Context

Each stanza names the recipient key it was sealed to, so a reader can pick the
right private key without trial decryption. Keys also need a representation
for distribution (a JWKS server).

## Decision

Settled in the project plan (decision 13); recorded here in Phase 0.

- A recipient public key is the raw encoding that HPKE `SerializePublicKey`
  produces for the wrap suite's KEM (1665 bytes for MLKEM1024-P384, 1568 bytes
  for ML-KEM-1024). No ASN.1 or X.509 wrapping on the wire.
- A private key is stored as the KEM's seed (32 bytes for the hybrid, 64 bytes
  for ML-KEM), per draft-ietf-hpke-pq.
- A **key ID** is a thumbprint: a hash, under a post-specific label, of the
  suite's KEM identifier and the raw public key. Every language computes it
  identically. The Phase 1 spec fixes the label, the hash and the length.
- A **JWK mapping** is defined in the spec (key type, algorithm names, `kid` as
  the base64url key ID), aligned with RFC 9964's `AKP` key type and with
  draft-ietf-jose-hpke-pq-pqt where those define names.

## Consequences

- Key IDs are stable, linkable identifiers. Anyone who sees an object learns
  which keys can open it. The threat model records this; an anonymous-recipient
  extension can be added later without a format change.
- Key rotation produces a new key ID.
