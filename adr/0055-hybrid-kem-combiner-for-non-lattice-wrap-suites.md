<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0055. Combine HQC and FrodoKEM with P-384 by the UG framework of draft-irtf-cfrg-hybrid-kems-12

- **Status:** Proposed; not approved at Gate 1 (2026-12-12). The maintainer
  requires published test vectors for the combined HQC and FrodoKEM hybrids
  before any implementation; T2 and T3 wait for them
- **Date:** 2026-12-11
- **Related:** ADR 0006, ADR 0026, ADR 0056, ADR 0057; spec sections 3,
  6.4, 8.1, 8.2, 11.4; registry IDs W-0x0001, W-0x8101, W-0x8103

## Context

W-0x8101 (HQC256-P384) and W-0x8103 (FRODO1344SHAKE-P384) pair a KEM that
is not lattice-based with P-384, so that an object survives a break of
either. Every existing wrap suite gets its KEM from draft-ietf-hpke-pq-05,
whose KEMs come from draft-irtf-cfrg-concrete-hybrid-kems. Neither draft has
an HQC or FrodoKEM hybrid, and no HPKE KEM identifier exists for one.

CLAUDE.md says: "The only combiners allowed are the ones specified in
draft-ietf-hpke-pq. Implementing a draft's exact algorithm on a provider's
primitives is acceptable only if it reproduces the draft's test vectors
byte for byte." The trials cannot meet that rule as written, so this ADR
asks for a narrow exception.

Sources (`reports/optional-suites-survey.md` has the details):

- **draft-irtf-cfrg-hybrid-kems-12** (2026-07-06), section 5, defines four
  frameworks. UG and UK use the universal combiner
  `KDF(concat(ss_PQ, ss_T, ct_PQ, ct_T, ek_PQ, ek_T, label))`. CG and CK
  use the C2PRI combiner, which leaves out `ct_PQ` and `ek_PQ` and so
  relies on the PQ KEM being ciphertext second-preimage resistant (C2PRI).
  Section 5.3: UG "should be used in cases where the application wants to
  use a nominal group for the traditional component, and does not want to
  rely on the C2PRI assumption for the PQ KEM." The seed is the
  decapsulation key; `expandDecapsKeyG` splits `PRG(seed)` into `seed_PQ`
  and `seed_T`. The draft has **no test vectors** for any generic
  framework.
- **draft-irtf-cfrg-concrete-hybrid-kems-04** (2026-07-06) instantiates
  MLKEM1024-P384 as **CG**, with PRG = SHAKE256, KDF = SHA3-256, the ASCII
  name as the label, and P-384 as a nominal group (Nelem 97, Nseed 48,
  rejection sampling); Appendix B has vectors.
- C2PRI for HQC and FrodoKEM was argued in eprint 2025/1397. Whether that
  covers HQC v5.1 and salted FrodoKEM is not established.
- RFC 9180 and draft-ietf-hpke-hpke-06 define no private-use range of HPKE
  KEM identifiers. draft-ietf-hpke-pq-05 plugs a hybrid KEM into HPKE with
  `shared_secret` = the hybrid `ss`, `Nenc` = `Nct`, `Npk` = `Nek` and
  `suite_id = concat("KEM", I2OSP(kem_id, 2))`.

## Decision

**Framework: UG** from draft-irtf-cfrg-hybrid-kems-12, section 5.3, for
both suites. It does not depend on C2PRI of HQC v5.1 or salted FrodoKEM,
and costs only hashing the PQ ciphertext and key (about 22 KB for HQC,
43 KB for FrodoKEM) per encapsulation and decapsulation.

**Instantiation**, following concrete-hybrid-kems-04 for every choice the
two have in common:

| | W-0x8101 HQC256-P384 | W-0x8103 FRODO1344SHAKE-P384 |
| --- | --- | --- |
| KEM_PQ | HQC-256, HQC v5.1 (spec 2026-11-09; reference v5.1.0) | FrodoKEM-1344-SHAKE, salted (ISO/IEC 18033-2 Amd 2) |
| KEM_PQ.DeriveKeyPair(seed_PQ) | HQC key generation from its 32-byte seed | FrodoKEM key generation from its randomness `s ‖ seedSE ‖ z`, 112 bytes |
| Group_T | P-384 as in concrete-hybrid-kems-04 (Nelem 97, Nseed 48, rejection sampling; a seed that fails is rejected, spec 8.1) | same |
| PRG | SHAKE256 | SHAKE256 |
| KDF | SHA3-256 | SHA3-256 |
| KEM_H.Nseed (= private key) | max(32, 48) = 48 | max(112, 48) = 112 |
| KEM_H.Nss | 32 | 32 |
| KEM_H.Nek (public key) | 7237 + 97 = 7334 | 21,520 + 97 = 21,617 |
| KEM_H.Nct (`enc`) | 14,421 + 97 = 14,518 | 21,696 + 97 = 21,793 |
| Label (ASCII) | `post-HQC256-P384-UG` | `post-FRODO1344SHAKE-P384-UG` |

The labels are not a suffix of each other or of any label registered in the
draft's Hybrid KEM Labels registry, as the draft requires. They are not
registered with IANA during the trial.

**HPKE.** Each hybrid is an HPKE KEM exactly as draft-ietf-hpke-pq-05 uses
MLKEM1024-P384: `shared_secret` = `ss_H`, `enc` = `ct_H`, `Npk` = `Nek`,
`Nsk` = `Nseed`, `DeriveKeyPair` and `SerializePublicKey` as there. The
KDF is HKDF-SHA384 (0x0002), the AEAD AES-256-GCM (0x0002), mode base. The
RFC 9180 key schedule (section 5.1) is unchanged and takes `ss_H` as its
`shared_secret`.

**KEM identifier in `suite_id`.** No codepoint exists and HPKE has no
private-use range, so the KEM identifier is the wrap suite ID: 0x8101 and
0x8103. These are unassigned in the HPKE KEM registry today. They make
the HPKE profile post-specific: interoperable only with post, never with a
generic HPKE stack. If IANA ever assigns either value to another KEM, nothing
in post changes meaning, because the KEM is fixed by the wrap suite, which
`aad` and the key ID also bind. A standard codepoint, when one exists, means
a new wrap suite ID.

**Stanza bindings unchanged.** `info = "post/stanza" ‖ H_OC` and
`aad = u16(wrap_suite_id) ‖ key_id` stay exactly as in spec 6.4, and so do
key IDs (spec 8.2, with the hybrid public key) and the stanza layout (ADR
0056).

**Hard rule.** CLAUDE.md's combiner rule gains one exception: the UG
framework of draft-irtf-cfrg-hybrid-kems-12, instantiated exactly as above,
for W-0x8101 and W-0x8103 only, while they are Proposed (ADR 0057). The
maintainer edits CLAUDE.md if this ADR is accepted.

**Test plan.** The generic framework has no published vectors, so the
implementation is checked in layers, and every layer must pass byte for
byte before any trial vector is generated:

1. **Shared code, against published vectors.** One implementation of
   `expandDecapsKeyG`, `prepareEncapsG`, `prepareDecapsG` and both
   combiners, parameterised by framework. Instantiated as CG with
   ML-KEM-1024 and P-384, it must reproduce every MLKEM1024-P384 vector in
   concrete-hybrid-kems-04 Appendix B (seed expansion, keys, `ct`, `ss`).
   Through HPKE it must reproduce the draft-ietf-hpke-pq-05 vectors for KEM
   0x0051 (`DeriveKeyPair`, `enc`, `shared_secret`, key schedule). This
   covers the PRG split, P-384 sampling, the KDF and label handling.
2. **The universal combiner.** UG differs from CG only by adding `ct_PQ`
   and `ek_PQ` to the KDF input. A unit test checks the KDF input byte
   layout against the draft's formula, and a second instantiation (UG with
   ML-KEM-1024 and P-384, no published vectors) is cross-checked against an
   independent implementation written from the draft text in the test
   sources (Python, standard library plus `hashlib` SHAKE256 and SHA3-256,
   with ML-KEM and P-384 values taken from the CG vectors).
3. **Components, against their own vectors.** HQC-256 must reproduce the
   reference v5.1.0 KAT (`kats/ref/hqc-5/PQCkemKAT_32.rsp`, SHA-256
   `e5066df4…51095edb`) and FrodoKEM-1344-SHAKE its salted KAT, through the
   same `DeriveKeyPair` and encapsulation entry points the hybrid uses (with
   the test randomness source of ADR 0023).
4. **Cross-implementation.** For W-0x8103, the Rust trial (if Step 1's bar
   is met: RustCrypto `frodo-kem`) must produce byte-identical post
   vectors. W-0x8101 has no second implementation of HQC v5.1 that meets
   the bar, so it rests on layers 1 to 3.
5. **External review** of the instantiation before either suite moves past
   Proposed (spec 11.4 step 5).

## Consequences

- post gains its first combiner instance with no published vectors. The
  risk is bounded by reusing a draft framework unchanged, by layers 1 to 3,
  and by keeping both suites Proposed and test-only (ADR 0057).
- The suites are post-specific HPKE profiles; no generic HPKE library can
  open them.
- If the CFRG publishes UG vectors, or the HPKE working group assigns
  codepoints for HQC or FrodoKEM hybrids, the trial suites are replaced by
  new IDs that follow them (spec 3).
- If C2PRI of HQC v5.1 and salted FrodoKEM becomes established, CG would
  save the hashing cost, but only as new suite IDs.
- Revisit if draft-irtf-cfrg-hybrid-kems changes UG on its way to RFC: a
  changed framework is a new suite ID.

## Alternatives considered

- **CG (C2PRI combiner),** as concrete-hybrid-kems uses for ML-KEM.
  Cheaper, but rests on C2PRI of HQC v5.1 and salted FrodoKEM, which no
  source establishes for these revisions.
- **A triple hybrid with ML-KEM (W-0x8102, MLKEM1024-HQC256-P384).** Out of
  scope for the trials (design only); it needs a three-component framework
  that the draft does not define.
- **Two stanzas per recipient (ML-KEM and HQC).** Gives OR semantics: either
  stanza opens the object, so it is only as strong as the weaker KEM.
- **A KEM identifier from an unassigned HPKE range chosen at random.** No
  better than the wrap suite ID and less traceable.
- **Not using HPKE for these suites.** Would need a new key schedule and
  sealing construction, which is worse than a new KEM inside HPKE.
