<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0043. Refuse to re-sign a source whose signature was not verified, unless asked

- **Status:** Accepted (by the maintainer, 2026-12-06)
- **Date:** 2026-12-06
- **Related:** ADR 0017, ADR 0025, ADR 0040, ADR 0042, spec sections 12.2 to 12.4 and 12.6

## Context

Re-wrap, header transform and re-encrypt read their source under the upgrade
source policy, which does not require a signature. If the source declares a
signature whose verification key the key provider does not hold, the reader
skips verification, and the upgrade can then put a new signature over the
content. HPKE base mode is anonymous, so anyone who knows a recipient's public
key can make such a source; an upgrader that re-signs it vouches for content
nobody checked. Spec v0.2 left the protection to the caller (12.2: use a
source policy that requires a signature). The independent review of Phase 3
found the gap in all three libraries and confirmed it in the `post` runner.

## Decision

- An upgrade operation (re-wrap, transform, re-encrypt) that would write a new
  signature fails before writing anything when the source declares a
  signature that the upgrader cannot verify (its verification key is not
  held), unless the caller opts in explicitly (Java
  `Upgrader.Builder.allowResigningUnverified(true)`, Go
  `Upgrader.WithResigningUnverified()`, Rust
  `Upgrader::allow_resigning_unverified(true)`). The failure is a usage error,
  not one of the four error types.
- Dropping such a signature (no new signer) stays allowed: the output then
  claims nothing about its author.
- When the upgrader can verify the source's signature, it is verified as the
  source is read, and a failure leaves an incomplete output, as before.
- The `post` runner does not opt in: it reads a signed source under a policy
  that requires the signature whenever it re-signs, and reports whether a
  dropped signature was verified (ADR 0042).

## Consequences

- Misuse-resistant by default, in line with what ADR 0017 borrows from Tink:
  the safe behaviour needs no extra code, the unsafe one needs a named
  switch.
- Callers that re-sign during key rotation must hold every source signer's
  verification key, or opt in knowingly.

## Alternatives considered

- **Keep it the caller's duty (spec v0.2):** easy to miss, and the failure is
  silent.
- **Also refuse to drop an unverified signature:** stricter, but a re-wrap for
  key rotation would then need every signer's key even when no new signature
  is made; dropping claims nothing, so it is allowed.
