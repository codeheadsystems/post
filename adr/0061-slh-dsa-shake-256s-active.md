<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0061. Move SLH-DSA-SHAKE-256s (S-0x0002) to Active, and let a library leave it out

- **Status:** Proposed (Step 1 review; decisions 1 to 3 below are the
  maintainer's and settled, the rest is proposed)
- **Date:** 2026-12-31
- **Related:** ADR 0010, 0032, 0033, 0036, 0044, 0053, 0057, 0058, 0059;
  spec sections 6.7, 7.3, 8.5, 11.2 to 11.4, 15.2, 15.3; registry IDs
  S-0x0001, S-0x0002; `reports/slh-dsa-active-survey.md`
- **Supersedes, once accepted:** in ADR 0059, the "Admission" decision, the
  sentence that ties the Inspector's report to `upstream`, the location of
  the vectors, and the statement that a 0.2 reader reports a format error.
  The keys, signing, name and library decisions of ADR 0059 stand. In ADR
  0057, only the requirement that Go gain the trial-suite policy settings.

## Context

On 2026-12-30 NIST moved up the end dates of quantum-vulnerable public-key
algorithms and named ML-KEM, ML-DSA and SLH-DSA as the replacements
([NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)).
post's only Active signature suite, ML-DSA-87, is lattice-based. SLH-DSA
(FIPS 205) rests on hash functions only, so it is the fallback if lattices
weaken. S-0x0002 is built in Java and Rust and reproduces its vectors byte
for byte in both.

Changing the registry state alone would be wrong in both directions:

- **Java and Rust would still refuse it.** They treat any suite that records
  `upstream` as a trial suite, whatever its state. S-0x0002 keeps that
  metadata.
- **Go would accept it without verifying it.** Go refuses S-0x0002 only
  because its state is Proposed. With the state changed to Active, Go
  returned the plaintext of an object whose S-0x0002 signature had been
  corrupted, with no error, under the default, `strict` and `upgrade-source`
  policies. Go cannot hold an S-0x0002 key, and a reader without the key
  skips the signature (spec section 10).

## Decision

**Settled by the maintainer.**

1. S-0x0002 moves to **Active** in the next minor release, 0.3.0. Its ID,
   encodings, context string and signature format do not change.
2. Go refuses S-0x0002 under every policy until it can verify it. There is no
   Go port and no new Go dependency.
3. Rust ships with `slh-dsa` =0.2.0, which has not been audited and makes no
   constant-time claim. The README, SECURITY.md, the changelog and the crate
   documentation say so.

**Recommendation to users (proposed).** ML-DSA-87 (S-0x0001) stays the
registry default and the suite post recommends. S-0x0002 is for long-lived
archives: signing takes 1.4 s in Java and 1.2 s in Rust, and a signature is
29,792 bytes.

**Trial suites (proposed).** A suite is a trial suite if and only if

    tier != core  or  state == proposed

`upstream`, `kats` and `review_date` are provenance and never affect
admission. The registry schema and the generators already use exactly this
rule to decide who must record the metadata, so only the library predicates,
the spec text and some comments change. Consequences of the rule:

- A core suite stops being a trial suite when it leaves Proposed, for good.
  Deprecated, Retired and Withdrawn then apply to it as to any suite.
- An Optional or Experimental suite is a trial suite in every state.
- Naming a suite that is not a trial suite in `allowSuites` has no effect, as
  today. Code written for 0.2 with `allow:S-0x0002` keeps working.
- The Inspector no longer lists S-0x0002 as a trial suite. Its upstream
  revision stays available from the suite constant.
- Production writers may write it. The default, `strict`,
  `require-signature`, `allow-experimental` and `upgrade-source` policies
  admit it. `cnsa` does not, because it lists S-0x0001 only.

**Suites a library may leave out (proposed).** Spec section 11.2 marks the
Active suites that a library may leave out. Today that is S-0x0002 only.
(The spec says "may be left out", not "optional", because `optional` is
already the name of a tier.) Spec 15.3 then requires of a library that leaves
one out:

- It MUST refuse every well-formed object that uses the suite, with the
  `policy` error, under every policy including custom ones, whatever the
  suite's state, and before it queries the key provider or releases
  plaintext.
- It MUST NOT write the suite or accept a key of it.
- Its documentation MUST name the suites it leaves out.
- It passes every other vector. For the suite's own vector file it MUST
  report `policy` for every `object` and every upgrade `source`, whatever the
  file expects.
- The interop matrix checks the refusal instead of the round trip.

Go decides this from a hand-written list of the suites it implements, not
from the registry. A suite that a regenerated registry adds is therefore
refused until someone adds it to the list. The check covers wrap, content and
signature suites.

**JWK Sets (proposed).** In a JWK Set, a reader skips a key of a signature
suite that is in its registry and that it leaves out, as ADR 0053 does for
unknown wrap suites. The suite is registered, so the reader still checks
everything except that `priv` derives `pub`: `use`, the lengths, the base64url
form, the `kid`, and duplicates. A single such JWK is still a `format` error.
Without this rule, one SLH-DSA key in a shared JWK Set makes Go reject every
key in it, which is the lock-out ADR 0053 was written to prevent.

**Vectors (proposed).** `vectors/trial/s-0x0002.json` becomes
`vectors/s-0x0002.json`, one file for the suite, so that a library which
leaves the suite out has one file to treat differently. The two signer keys
are appended to `vectors/keys.json`. Every object, input and intermediate
value keeps its bytes. The vector IDs lose the prefix `trial-`, and `policy`
values change where the survey lists them. `vectors/trial/` goes away until
there is another trial suite.

**Registry (proposed).** `state: active`, a history entry citing this ADR, and
`min_library_versions` `{"java": "0.3.0", "rust": "0.3.0"}`. Go is absent
because it does not implement the suite. Registry and specification become
0.3.

**Java signing (proposed).** Do not cache an expanded key. Bouncy Castle's
`SLHDSAPrivateKeyParameters` has a constructor that takes the three seed
parts and `PK.root`, and `SignerPrivateKey` already holds `PK.root` in its
public key. Building the parameters from those skips the 109 ms derivation.
No secret lives longer than today, and the per-signature copy is still
destroyed after use.

## Consequences

- post has two Active signature suites on unrelated assumptions. An object
  still carries only one signature (ADR 0058 covers two).
- **What a 0.2 reader does with an S-0x0002 object.** The 0.2.0 registry
  contains S-0x0002 as Proposed, so 0.2.0 reports `policy`, not `format`.
  Java and Rust 0.2.0 read and verify it if the policy names it. `post` 0.2.0
  has no option for that, so it cannot decrypt or upgrade such an object, but
  it can inspect it. Go 0.2.0 refuses it under every preset.
- **Go 0.2.0 has a gap.** A custom Go policy whose allowed states include
  Proposed accepts S-0x0002 objects without verifying the signature. The fix
  above closes it.
- The release notes should warn about: upgrading every reader before any
  writer signs with S-0x0002; Go readers refusing those objects; not putting
  S-0x0002 keys into JWK Sets that Go 0.2 reads; the Go 0.2.0 gap; the
  default policy now accepting a second signature suite (set
  `signatureSuites` to restrict it); signing time and size; and the Rust
  audit and timing status.
- No suite in the registry is a trial suite any more. The admission code for
  trial suites stays, and is tested through the rule itself instead of
  through S-0x0002.
- Revisit decision 3 when `slh-dsa` is audited, and decision 2 when Go's
  standard library gains SLH-DSA.

## Alternatives considered

- **Remove `upstream` from S-0x0002 when it becomes Active.** This needs no
  code change, but it deletes provenance to steer behaviour, and the next
  suite that keeps its metadata has the same problem.
- **A `trial` flag in the registry.** It can contradict the tier and state.
- **Keep Go safe with a deny-list, or by state.** Both fail open when the
  registry changes, which is the defect being fixed.
- **Go reads the object and reports the signature as unverified.** Spec
  section 10 allows this for a missing key. But an application cannot fix it
  by supplying the key, and the maintainer has decided that Go refuses.
- **Add the vectors to `kat.json`, `negative.json` and `upgrade.json`.**
  Libraries that leave the suite out would then need exceptions inside files
  that otherwise apply to everyone.
