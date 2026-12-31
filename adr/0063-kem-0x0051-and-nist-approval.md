<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0063. Make no FIPS claim for KEM 0x0051 until NIST settles its key generation

- **Status:** Accepted (by the maintainer, 2026-12-31)
- **Date:** 2026-12-31
- **Related:** ADR 0006, 0008, 0014, 0044, 0062; spec sections 3, 6.4; wrap
  suites W-0x0001, W-0x0002, W-0x0003

## Context

NIST lets a classical scheme that is disallowed on its own remain "one input
to an approved composite (hybrid) key-establishment technique, such as one
that combines it with ML-KEM, as long as another input comes from an approved
key-establishment scheme"
([transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines),
2026-12-30). W-0x0001 and W-0x0002 use HPKE KEM 0x0051 (MLKEM1024-P384). This
ADR asks whether that KEM is such an approved composite. The answer matters
only for FIPS claims. It says nothing about whether the KEM is secure.

**What KEM 0x0051 computes.** draft-ietf-hpke-pq-05 takes it from
draft-irtf-cfrg-concrete-hybrid-kems, section 4.3, which uses the CG framework
of draft-irtf-cfrg-hybrid-kems-12:

```text
ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")
(seed_PQ, seed_T) = split(SHAKE256(32-byte seed))
```

`seed_PQ` is ML-KEM's `(d, z)`, and the P-384 private key comes from `seed_T`
by rejection sampling. `ct_PQ` and `ek_PQ` are not hashed. The draft relies
on ML-KEM being C2PRI instead.

## Findings

**1. The combiner has an approved form. Yes, with one detail open.**

- SP 800-227 section 4.6.2 approves `K = KDM((S1, ..., St), OtherInput)`
  (expression 14) if at least one shared secret comes from SP 800-56A,
  SP 800-56B or an approved KEM. The others need not be approved, and the
  order is free.
- Its example, expression 15, is a plain approved hash over the secrets, the
  ciphertexts, the encapsulation keys and a domain separator. SHA3-256 is an
  approved hash for this (SP 800-56C Rev. 2, Table 1).
- KEM 0x0051 hashes fewer values than the example. Expression 14 allows that:
  ciphertexts and keys are optional inputs (section 4.6.2). Section 4.6.3
  *encourages* combiners that preserve IND-CCA generically, which hash both
  ciphertexts. It does not require them. This combiner is not of that kind.
- Plain concatenation is allowed when it is unambiguous. Here every field
  before the fixed label has a fixed length.
- **Open:** SP 800-56C Rev. 2 section 4.1 defines the one-step KDF as
  `H(counter || Z || FixedInfo)` with a 4-byte counter. KEM 0x0051 has no
  counter. Neither does expression 15, which SP 800-227 presents as an
  instance of that KDF. The two texts do not agree literally.

**2. Whether an input comes from an approved scheme is not settled.**

- The approved input has to be ML-KEM. FIPS 203 section 3.3 says that the
  random bytes of `ML-KEM.KeyGen` "shall be generated using an approved RBG".
  KEM 0x0051 derives `(d, z)` with SHAKE256 from a 32-byte seed instead.
  SP 800-227 requires an ML-KEM implementation to comply with FIPS 203 (RS1).
- P-384 cannot fill the role instead. SP 800-56A Rev. 3 section 5.6.1.2.2
  takes the candidate private key from an RBG, and here it also comes from
  SHAKE256.
- Encapsulation is not affected: ML-KEM's `m` is fresh randomness.
- We found no NIST text that allows, or forbids, expanding one seed into the
  key pairs of a composite.

**3. HPKE's key schedule is a separate open question.** FIPS 203 says keys
derived from ML-KEM's shared secret "shall be derived ... in an approved
manner". RFC 9180 computes `secret = LabeledExtract(shared_secret, "secret",
psk)`, where the shared secret is the HMAC key (the salt). SP 800-227
describes two-step derivation as applying extraction *to* the shared secret.
This affects W-0x0003 as well, so switching to pure ML-KEM does not avoid it.

**Conclusion.** The combiner fits an approved form. The sources do not settle
whether KEM 0x0051 as a whole, or HPKE around it, is approved.

## Decision

- post makes no FIPS or "approved composite" claim for any wrap suite. No
  document may say that W-0x0001 stays allowed after 2032 because it is a
  hybrid. They may say that its status is open, and cite this ADR.
- post does not change the combiner, the key derivation or the default suite
  for this. The combiner rule in CLAUDE.md stands.
- The maintainer asks NIST (the pqc-forum list) and the HPKE working group
  three questions: whether seed expansion for a composite meets FIPS 203,
  whether expression 15 needs the counter, and how HPKE's `LabeledExtract`
  fits SP 800-56C.
- The FIPS mode of ADR 0014 may not offer W-0x0001 or W-0x0003 until those
  questions have answers. A validated module would be needed in any case, and
  post has none today.

## Consequences

- Users with FIPS obligations get "not settled" rather than a claim they
  might rely on.
- Revisit when NIST answers, when an ACVP test for a composite KEM appears,
  or when the drafts become RFCs.

## Alternatives considered

- **Claim approval from SP 800-227 section 4.6.2 alone.** It covers the
  combiner but not the generation of the keys that feed it.
- **Generate the two component keys independently.** The seed is KEM 0x0051's
  private key format, so this would be another KEM, and a home-made one.
- **Recommend W-0x0003 for FIPS.** It removes the composite question but not
  finding 3, and it removes the classical hedge.

## Sources

Read on 2026-12-31: SP 800-227 (September 2025) sections 3.1, 4.3 and 4.6;
SP 800-56C Rev. 2 sections 2 and 4; SP 800-56A Rev. 3 section 5.6.1.2;
FIPS 203 section 3.3; draft-ietf-hpke-pq-05;
draft-irtf-cfrg-concrete-hybrid-kems-04 sections 3 and 4.3;
draft-irtf-cfrg-hybrid-kems-12 section 5; RFC 9180 sections 4 and 5.1.
