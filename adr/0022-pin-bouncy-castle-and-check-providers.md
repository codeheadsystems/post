<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0022. Pin Bouncy Castle 1.87 and check it against upstream vectors

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0006, ADR 0008, ADR 0009, ADR 0010, reports/phase0-library-survey.md

## Context

Hard rule: never trust a plausible-looking API for a security-critical
primitive; check the provider's source and test vectors first.

Phase 0 findings:

- Bouncy Castle 1.87 (released 2026-11-11, the latest on Maven Central) adds
  HPKE KEMs 0x0050 and 0x0051 and follows draft-ietf-hpke-pq-05. Its own
  tests check 0x0051 only by round trip, with no known-answer vectors.
- The local `../bc-java` checkout (2026-08-11) predates 1.87 and lacks
  0x0051, so the authority is the 1.87 `-sources.jar` and the `r1rv87` tag.
- 1.87 changed ML-KEM and X-Wing `DeriveKeyPair` (keys derived from the same
  input differ from 1.86).
- Bouncy Castle draws EC blinding randomness from the same global source as
  KEM randomness (`CryptoServicesRegistrar`).
- Malformed inputs surface as several exception types
  (`IllegalArgumentException`, `IllegalStateException`,
  `InvalidCipherTextException`, and others).

## Decision

- Pin `org.bouncycastle:bcprov-jdk18on:1.87` exactly, with its SHA-256
  (`12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa`, matching
  Maven Central's published checksum) in Gradle dependency verification.
- The Java test suite carries **provider conformance tests** that must pass
  before any Bouncy Castle upgrade lands:
  - draft-ietf-hpke-pq-05 vectors for KEMs 0x0042, 0x0051 (and 0x0050 for the
    test-only suite): key derivation, deterministic encapsulation, every
    ciphertext and export;
  - every RFC 9180 PSK-mode vector (recipient side), which exercises the PSK
    key schedule;
  - a PSK-mode vector for 0x0042 and 0x0051 on which Bouncy Castle 1.87, Rust
    `hpke` 0.15.2 and `hpke-rs` 0.8.1 agree byte for byte;
  - NIST ACVP ML-DSA-87 keyGen, sigGen and sigVer vectors (pure interface, with
    context);
  - Wycheproof HKDF-SHA-384, HMAC-SHA-384 and AES-256-GCM vectors.
- The library maps every provider exception during parsing, unwrapping or
  decryption to the uniform post error types.

## Consequences

- A Bouncy Castle upgrade is a deliberate change: new version, new checksum,
  conformance tests green, ADR if behaviour changed.
- Private keys are stored as seeds, so a provider change in seed expansion
  would be caught by the `DeriveKeyPair` and deserialisation checks.
