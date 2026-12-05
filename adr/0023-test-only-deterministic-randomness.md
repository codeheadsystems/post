<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0023. Inject deterministic randomness only in test builds

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0022, vectors/README.md

## Context

Known-answer vectors must regenerate byte for byte, so every random input
(DEK, `object_id`, HPKE encapsulation randomness, signature randomness) must
be reproducible in the vector generator. Production builds must not be able to
select a deterministic source.

Phase 0 findings about Bouncy Castle 1.87:

- Base mode has a derandomized entry point,
  `HPKE.setupBaseS(pkR, info, ier)`, where `ier` is the draft's `ikmE`
  (32 bytes for ML-KEM-1024, 80 bytes for MLKEM1024-P384). PSK mode has none.
- The randomized entry points (`setupBaseS(pkR, info)`, `SetupPSKS(...)`)
  draw the encapsulation randomness in one read from
  `CryptoServicesRegistrar.getSecureRandom()`, which a test can replace with
  `setSecureRandomProvider`. The hybrid KEM then draws more bytes from the same
  source for EC blinding; blinding does not change any output.
- With the registrar pinned to "ikmE first, then a deterministic filler", the
  randomized API reproduced the draft's `enc` for every post-quantum KEM in
  base mode, and gave the same `enc` in PSK mode (Phase 0 harness).

## Decision

- The library calls only the randomized Bouncy Castle entry points, in both
  base and PSK mode, so known-answer tests exercise the production code path.
- The library takes its own randomness (DEK, `object_id`, signature
  randomness) from an internal `RandomSource`; production uses
  `SecureRandom`.
- The deterministic source (a SHAKE256 stream keyed by a per-vector label) and
  the `CryptoServicesRegistrar` hook live only in the **test source set** of the
  Java library. The vector generator runs from the test classpath. The public
  API has no way to supply a `RandomSource`, and a test checks that the
  published jar contains no deterministic source.
- The registrar hook is installed for the duration of one generation step on
  one thread and removed afterwards. Tests that use it do not run in parallel
  with other tests.

## Consequences

- If a Bouncy Castle upgrade changes how many bytes it reads, or in what order,
  regenerated vectors change. The byte-identical regeneration check in CI
  catches that.
- Languages without a derandomized encapsulation path (Go's standard library,
  for example) verify the known-answer vectors on the decrypt side only and use
  round trips for encryption.
- In production, Bouncy Castle draws HPKE encapsulation randomness from the
  JVM-wide `CryptoServicesRegistrar.getSecureRandom()`, not from the library's
  `RandomSource`. Its default is a CSPRNG; an application that installs a weak
  source there weakens every stanza. The spec (section 14) and the library
  documentation say so. Pinning the registrar in production would change
  global state for every other Bouncy Castle user in the JVM, so the library
  does not do it.
