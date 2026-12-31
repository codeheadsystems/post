<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0058. Two signatures: a signature list in format 1, not a composite suite

- **Status:** Accepted for the five points under "Maintainer's decisions"
  (2026-12-31); the rest is still a recommendation. Not implemented; it must
  land before 1.0 freezes format 1
- **Date:** 2026-12-11
- **Related:** ADR 0010, ADR 0025, ADR 0039, ADR 0040, ADR 0043, ADR 0057;
  spec sections 5.2, 5.6, 5.9, 6.7, 10, 12; registry IDs S-0x0001, S-0x0002

## Context

post allows one optional signature (ADR 0025). The header declares it
(`sig_suite_id`, `signer_key_id`) before the header MAC, and a fixed-length
footer carries it, over `SHA-384(header) || SHA-384(body)` with the
context string `"post/<major>/signature"`.

SLH-DSA-SHAKE-256s (S-0x0002, FIPS 205) rests only on hash functions. A
sender who wants to survive a break of ML-DSA's lattice assumptions without
giving up ML-DSA-87 would sign with both, and a reader would require both
(AND). There are two ways to carry that:

- **A signature list:** the header declares several signatures, the footer
  carries them all, each is an ordinary signature of its own suite.
- **A composite suite:** one new signature suite whose key is a pair of
  keys and whose signature is a pair of signatures, verified together.

CLAUDE.md allows no home-made constructions. The IETF composite signature
work (draft-ietf-lamps-pq-composite-sigs) pairs ML-DSA with RSA, ECDSA or
EdDSA, not with SLH-DSA, so a composite ML-DSA-87 + SLH-DSA suite would be
post's own construction.

The format 0 layout has room for exactly one declaration, so any list is a
wire-format change. Format 1 is the test-only preview of 1.0 (ADR 0039),
whose layout can still change.

## Decision

### Maintainer's decisions (2026-12-31)

1. Two signatures are carried as a **signature list in format 1**, not as a
   composite suite.
2. A library that leaves out one of the listed suites **refuses the whole
   object** with `policy` (ADR 0061), even if it could verify another
   signature. Go therefore cannot read an object signed with both ML-DSA-87
   and SLH-DSA-SHAKE-256s until it implements the latter.
3. **At most one signature per suite.** Two ML-DSA-87 signers on one object
   are not possible; allowing them later needs a new format version.

4. **A reader reports which signatures it verified and which it did not.**
   Requiring both stays a matter of reader policy.

5. **An upgrade does not silently drop one of two signatures.** It refuses
   unless the operator supplies a signer for each, or names the signature to
   drop (ADR 0043, applied per signature).

### Design

Recommended, not to be implemented in the trials:

**A signature list, in format 1 only.**

- `signature_declaration` becomes `sig_count` (u8, 0 to 4) followed by
  `sig_count` entries of (`sig_suite_id`, `signer_key_id_length`,
  `signer_key_id`), in strictly increasing order of `sig_suite_id`. One
  suite appears at most once. The header MAC covers the whole list, so no
  signature can be stripped or added without breaking the MAC.
- The footer is the signatures in declaration order, each of its suite's
  fixed length.
- Each signature is its own suite's ordinary algorithm over the same input
  as today: `SHA-384(header from the magic through the header MAC) ||
  SHA-384(body)`, with that suite's context string. Because the header
  includes the whole list, each signature also covers the declaration of
  the others.
- A reader verifies every declared signature for which its key provider
  holds the key. The stream reports success only after all of those and
  the final chunk verify. A policy may require named signature suites
  (`requireSignatures = {S-0x0001, S-0x0002}`); a required suite that is
  missing or unverifiable is a policy or authentication failure, as today.
- Every listed suite passes the policy checks on its own, including the
  same-class rule.
- Upgrades (spec 12) re-sign or drop each signature separately (ADR 0043).
- Format 0 keeps one signature. A format 0 object moves to a list by header
  transform to format 1.

## Consequences

- No new cryptographic construction: each signature is a plain FIPS 204 or
  FIPS 205 signature, so nothing needs external review beyond the format.
- AND semantics come from policy (`requireSignatures`), not from the
  signature itself. A reader without the policy setting verifies what it
  can, so the sender's intent ("both") is enforced only by readers that ask
  for it. This matches how post treats the single signature today.
- Footers grow: ML-DSA-87 (4627 bytes) plus SLH-DSA-SHAKE-256s (29,792
  bytes) is about 34 KB per object, outside the header limit (ADR 0056).
- Format 1's layout changes, with new vectors; the change must land before
  1.0 freezes format 1.
- Signer keys stay one key per suite, so key IDs, JWKs and key providers do
  not change.

## Alternatives considered

- **A composite suite (for example S-0x0003 ML-DSA-87+SLH-DSA-SHAKE-256s).**
  No layout change, works in format 0, and a single suite carries the AND by
  itself. But it is a new construction with no standard to follow (key
  encoding, key ID, how the two signatures are bound to each other and to
  the message, strong unforgeability of the pair), which CLAUDE.md forbids
  without an upstream specification and its vectors. Reconsider if the IETF
  or NIST specifies an ML-DSA + SLH-DSA composite.
- **A list in format 0 behind a critical extension.** Avoids a format
  version change, but puts a second signature's declaration in an extension
  that older readers reject anyway, and splits the signature rules between
  two places.
- **One signature, chosen per object (today).** No change. A sender picks
  ML-DSA-87 or SLH-DSA, not both. Adequate unless a deployment needs to
  survive the failure of either signature family.
- **Nested objects (sign the object, then wrap it with a second signer).**
  Needs no format change, but the outer signature covers only the inner
  object's bytes, not the same input, and every reader must unwrap twice.
