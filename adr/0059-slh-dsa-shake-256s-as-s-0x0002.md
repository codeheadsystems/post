<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0059. SLH-DSA-SHAKE-256s as S-0x0002: a Proposed core suite admitted only by name

- **Status:** Accepted (decided while implementing trial T1, 2026-12-12; the
  maintainer approved starting T1 in Java and Rust); admission, the
  Inspector rule and the location of the vectors superseded by ADR 0061
- **Date:** 2026-12-12
- **Related:** ADR 0010, ADR 0022, ADR 0023, ADR 0025, ADR 0034, ADR 0036,
  ADR 0037, ADR 0048, ADR 0057; spec sections 3, 6.7, 7.3, 8.1, 8.4, 11.2,
  11.3, 15.1, 15.2; registry ID S-0x0002

## Context

Trial T1 adds SLH-DSA-SHAKE-256s (FIPS 205) as signature suite S-0x0002, in
the standard range and in state Proposed. ADR 0057 sets the policy for
trial suites but leaves S-0x0002 ambiguous. It says that standard-range
suites have tier `core` and that "a core suite in state Proposed stays
unusable", and also that `allowSuites` "can also admit ... S-0x0002". Both
cannot hold. It also requires the Inspector to report tier and revision
only for non-core suites, while the task asks for them for any optional
suite.

The spec also has nothing yet on SLH-DSA's key encoding, its signing
randomness, its JWK name or a Rust provider.

Checks made before deciding (source-first, CLAUDE.md):

- Bouncy Castle 1.87 (`bcprov-jdk18on`, SHA-256 `12d2d3dd…565b9aa`) passes all
  38 NIST ACVP cases for SLH-DSA-SHAKE-256s with the external, pure
  interface and a context string: keyGen group 10 (10 cases), sigGen groups
  29 (deterministic) and 65 (hedged, 7 cases each), sigVer group 29 (14
  cases, valid and invalid). Files: `usnistgov/ACVP-Server@c719d09b`
  `SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json`, SHA-256
  `37e3005b…09c8592`, `88ebee9d…6693347` and `fc63f098…c092d0`. Bouncy
  Castle's own tests cover only the internal interface, so the external
  interface is now in post's provider conformance data.
- `SLHDSASigner` builds the FIPS 205 Algorithm 22 prefix `0x00 || len(ctx) ||
  ctx` itself, takes `opt_rand` (n = 32 bytes) from the `SecureRandom` it is
  given, and uses `PK.seed` when it is given none (the deterministic
  variant). `SLHDSAKeyPairGenerator.internalGenerateKeyPair(skSeed, skPrf,
  pkSeed)` is FIPS 205 Algorithm 18.

## Decision

**Admission.** S-0x0002 has tier `core` and state `proposed`. ADR 0057's
rule for a core suite in state Proposed is read as follows: it is unusable
except through an `allowSuites` entry that names it. The Optional-tier
switch never admits it, and neither does `allowExperimental`. Writers produce
it only in test builds (ADR 0023). This is the only way to satisfy both
sentences of ADR 0057 and the task's rule that every new suite is refused by
default.

**Registry metadata.** `upstream`, `kats` and `review_date` are required
for every suite whose tier is not `core` (ADR 0057) and also for every suite
in state `proposed`. S-0x0002 records FIPS 205, the ACVP files above and a
review date. The Inspector reports tier, state, upstream revision and review
date for every suite that records `upstream`. That covers every trial suite,
S-0x0002 included.

**Name.** The registry name and JWK `alg` is `SLH-DSA-SHAKE-256s`, FIPS 205's
parameter-set name, just as S-0x0001's is FIPS 204's `ML-DSA-87`. The schema's
name pattern admits lower-case letters after the first character. Generated
constants are upper-cased (`SLH_DSA_SHAKE_256S`).

**Keys (spec 8.1).**

- The public key is FIPS 205's 64 bytes: `PK.seed || PK.root`.
- The private key is a 96-byte seed: `SK.seed || SK.prf || PK.seed`, the three
  inputs of `slh_keygen_internal` (FIPS 205 Algorithm 18).
- A reader derives the public key from the seed, as it does for ML-DSA's
  32-byte seed, and the JWK rules of spec 8.5 ("derives a public key other
  than `pub`") apply unchanged.
- The 128-byte FIPS 205 private key encoding is not used. It carries
  `PK.root`, which a reader would have to check by recomputing it anyway.

**Signing (spec 6.7).** The message and context are those of S-0x0001:

```text
M = SHA-384(header) || SHA-384(body)
ctx = "post/<major>/signature"
```

The signature is `slh_sign(M, ctx, SK)` (FIPS 205 Algorithm 22, pure).
Writers use hedged signing: the 32-byte `opt_rand` comes from the CSPRNG,
and vectors record it as `signature_rnd`. Verification is `slh_verify`
(Algorithm 24). The signature is 29,792 bytes. The footer has no size limit
other than the suite's registered signature length.

**Libraries.**

- **Java:** Bouncy Castle 1.87 (no new dependency).
- **Rust:** RustCrypto `slh-dsa` = 0.2.0 (Apache-2.0 OR MIT), pinned with
  `=`, if its dependency tree passes `tools/check-licenses.py` and it passes
  the same ACVP subset. Otherwise the Rust port is skipped and the trial
  report says why.
- **Go:** no port (maintainer's decision at Gate 1; it would need circl).
  Go's generated registry includes S-0x0002, so Go parses such objects and
  refuses them under every policy.

**Vectors.** Trial vectors go into new files under `vectors/trial/`, so that
every existing vector file stays byte-identical. A library that implements
a trial suite passes that suite's trial vectors. A library that does not
implement it is still conformant (spec 15.3).

## Consequences

- No policy that exists today admits S-0x0002. Only `allow:S-0x0002` does.
- A 0.2 reader treats S-0x0002 objects as an unknown suite (format error).
  A reader with this registry treats them as a policy error unless the
  policy names the suite.
- Loading an SLH-DSA private key recomputes the top XMSS tree (tens of
  milliseconds). Signing takes about a second in Bouncy Castle 1.87, and a
  signature is 6.4 times the size of an ML-DSA-87 signature.
- When post moves S-0x0002 to Active, readers' default policy admits it.
  That is a minor release under spec 11.4, with no new ID: FIPS 205 is final,
  and the ID does not change meaning.

## Alternatives considered

- **Give S-0x0002 tier `optional`.** Then the Optional-tier switch would
  admit it. ADR 0057 defines that tier as "pending standard" with
  experimental IDs, which S-0x0002 is not.
- **The 128-byte FIPS 205 private key.** It would match other software's
  key files, but post stores seeds for every other suite, and a 96-byte seed
  cannot be inconsistent with its public key.
- **Deterministic signing.** It is simpler to test, but hedged signing is
  FIPS 205's default and what S-0x0001 uses. The vectors stay reproducible
  through `signature_rnd`.
