<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Optional-suite trials: report

- **Date:** 2026-12-12
- **Branch:** `trial/optional-suites` (not pushed, not merged)
- **Inputs:** the task prompt, `reports/optional-suites-survey.md` (Step 1),
  ADR 0055 to ADR 0059

## Outcome by trial

| Trial | Suite | Result |
| --- | --- | --- |
| T1 | S-0x0002 SLH-DSA-SHAKE-256s | **Built in Java and Rust.** Go: not ported (maintainer's decision at Gate 1); Go parses such objects and refuses them under every policy. |
| T2 | W-0x8103 FRODO1344SHAKE-P384 | **Not built.** The maintainer did not approve ADR 0055 (the combiner) without published test vectors for it. |
| T3 | W-0x8101 HQC256-P384 | **Not built**, for the same reason. The HQC pin is settled: v5.1, specification of 2026-11-09, reference `v5.1.0`. |
| T4 | S-0x8101 MAYO-5 | **Deferred.** Bouncy Castle 1.87 has only round 2. |
| T5 | S-0x8102 FAEST-256 | **Skipped.** No vetted implementation of the current version (v3.0). |

ADR 0056 (size limits) stays Proposed. It only matters once T2 or T3 is built.

## What was built (T1)

**Decisions.** ADR 0057 (accepted at Gate 1) sets the trial-suite policy.
ADR 0059 settles what 0057 left open for S-0x0002:

- **Admission:** S-0x0002 is a core-tier suite in state Proposed, admitted
  only by an allow-list entry that names it.
- **Keys:** private keys are 96-byte seeds.
- **Signing:** hedged, with the message and context of S-0x0001.
- **Name:** the JWK `alg` is `SLH-DSA-SHAKE-256s`.
- **Libraries:** Bouncy Castle 1.87 in Java, `slh-dsa` =0.2.0 in Rust.

**Registry** (`registry/post-registry.json`, schema, all three generators):

- Every suite has a `tier`.
- Trial suites also record `upstream`, `kats` (URL and SHA-256 of each file)
  and `review_date`. A trial suite is one whose tier is not `core`, or any
  Proposed suite. The schema and the Java and Rust generators require these
  fields.
- S-0x0002 pins FIPS 205 and the three NIST ACVP files
  (`usnistgov/ACVP-Server@c719d09b`).
- The generated constants carry the tier, the upstream revision and the
  review date. The KAT list stays in the registry only.

**Libraries (Java, then Rust):**

- **Signatures:** a signature layer for ML-DSA-87 and SLH-DSA-SHAKE-256s
  (`SignatureOps` in Java, `slhdsa_ops` in Rust).
- **Policy:** two new settings, an allow-list (`allowSuite`) and the Optional-tier
  switch (`optionalTier`). `allowExperimental` no longer admits trial suites.
  Named policies combine with `+`, for example
  `require-signature+allow:S-0x0002`.
- **Writers:** trial suites are written only by test builds.
- **Inspector:** reports tier, state, upstream revision and review date for
  every trial suite the header uses. This covers Java `HeaderInfo.trialSuites()`,
  Rust `HeaderInfo::trial_suites()`, and `post inspect`'s `trial_suites` list.

**Spec:** sections 3, 6.7, 7.1, 7.3, 8.1, 8.4, 8.5, 11.2, 11.3, 15.1, 15.2 and
15.3, plus the change log.

**Vectors** (`vectors/trial/`):

- `s-0x0002.json`: 3 known-answer vectors (empty, single-chunk,
  multi-chunk), 9 negative vectors and 1 upgrade vector.
- `keys.json`: the trial keys.
- Every random input comes from the scripted test source. Regeneration is
  byte-identical (`VectorsUpToDateTest`).
- Java and Rust both rebuild every known-answer and upgrade object byte for
  byte.

| Negative vector | Policy | Expected |
| --- | --- | --- |
| Suite under the default policy | `default` | `policy` |
| Only the Optional-tier switch | `optional-tier` | `policy` |
| Range-wide experimental switch | `allow-experimental` | `policy` |
| Upgrade source policy (Proposed is not released) | `upgrade-source` | `policy` |
| Wrong recipient key | `allow:S-0x0002` | `key-unavailable` |
| Wrong signer key, signature required | `require-signature+allow:S-0x0002` | `key-unavailable` |
| Corrupted KEM ciphertext | `allow:S-0x0002` | `authentication` |
| Corrupted signature | `allow:S-0x0002` | `authentication` |
| Truncated signature | `allow:S-0x0002` | `authentication` |

The upgrade vector re-wraps an object signed with S-0x0002 to a new
recipient and re-signs it with ML-DSA-87. That is the route off the trial
suite.

**Provider conformance.** Bouncy Castle 1.87 passes all 38 NIST ACVP cases
for SLH-DSA-SHAKE-256s through the external, pure interface with a context
string:

- keyGen: 10;
- sigGen: 7 deterministic and 7 hedged;
- sigVer: 14.

Bouncy Castle's own tests cover only the internal interface. A subset of the
ACVP cases now runs through each library's own seed expansion, signing and
verification: Java `slhDsaShake256sMatchesAcvp`, and the Rust equivalent.
The subset is in `tools/provider-vectors/data/slhdsa-shake-256s-acvp.json`:
3 keyGen, 6 sigGen and 9 sigVer cases, with 2 accepted and 7 rejected.

**The Rust dependency** (`slh-dsa` =0.2.0, Apache-2.0 OR MIT, RustCrypto):

- **Dependency tree:** it reuses the versions `ml-dsa` =0.1.2 already locks.
  Only `zerocopy` and `zerocopy-derive` (BSD-2-Clause OR Apache-2.0 OR MIT)
  are new, and `tools/check-licenses.py` passes.
- **Audit status:** its README says it has never been independently audited.
- **Timing:** it makes no constant-time claim.
- **Erasure:** with the `zeroize` feature it erases SK.seed and SK.prf on
  drop, but not the intermediate signing values.
- **Key derivation:** it goes through `SigningKey::slh_keygen_internal`
  (FIPS 205 Algorithm 18). That function is public but hidden from the
  crate's documentation, as a test-vector entry point.
- **Build profile:** Rust dev and test builds compile `post-envelope` at
  opt-level 1. At level 0 the trial tests took about 4 minutes.

**Fuzzing** (Jazzer, 600 s each, no findings):

- **Header parser:** 147,737,372 runs. Its seeds now include an S-0x0002
  header.
- **Body reader:** 603,040 runs. It gained an S-0x0002 variant, read under
  `allow:S-0x0002`, so it also mutates the 29,792-byte footer.

**Checks run:**

- **Java:** `./gradlew :post:test`, 347 tests, all pass.
- **Go:** `go vet` and `go test`, with and without `post_unstable_format_1`.
- **Rust:** `cargo fmt --check`, `cargo clippy -D warnings`,
  `cargo test --locked`, and `post-cli` with `unstable-format-1`.
- **Licences:** `tools/check-licenses.py`.
- **Audit:** `cargo audit` on both lockfiles, with cargo-audit 0.22.2
  locally. CI uses 0.23.0.
- **REUSE:** `reuse lint` passes for everything committed.

## Measurements

One machine: AMD Ryzen 7 7840U (16 threads), Linux, Java 25.0.5.1, Bouncy
Castle 1.87. Each time is the median per operation after warm-up, through
post's own code paths (`TrialMeasurements` in the Java test sources).

| Operation | W-0x0001 | S-0x0001 ML-DSA-87 | S-0x0002 SLH-DSA-SHAKE-256s |
| --- | --- | --- | --- |
| Key generation (seed to key) | 0.66 ms | 0.29 ms | 108.6 ms |
| Wrap (one stanza) | 1.85 ms | | |
| Unwrap (one stanza) | 1.88 ms | | |
| Sign | | 0.66 ms | 1371 ms (includes the 109 ms key derivation: post expands the key from its seed for each signature) |
| Verify | | 0.21 ms | 1.74 ms |

| Size | W-0x0001 | S-0x0001 | S-0x0002 |
| --- | --- | --- | --- |
| Public key | 1665 B | 2592 B | 64 B |
| Private key (seed) | 32 B | 32 B | 96 B |
| Stanza | 1752 B | | |
| Signature (footer) | | 4627 B | 29,792 B |

| Header and empty object (W-0x0001 recipients) | Unsigned | ML-DSA-87 | SLH-DSA-SHAKE-256s |
| --- | --- | --- | --- |
| 1 recipient: header | 1845 B | 1878 B | 1878 B |
| 1 recipient: whole empty object | 1861 B | 6521 B | 31,686 B |
| 10 recipients: header | 17,613 B | 17,646 B | 17,646 B |
| 10 recipients: whole empty object | 17,629 B | 22,289 B | 47,454 B |

T1 adds no wrap suite, so there is no trial wrap or unwrap to compare. The
signature sits in the footer, so the header does not depend on the
signature suite.

## Deviations from the prompt, and why

1. **One existing vector changed.** `neg-unknown-signature-suite` used 0x0002
   as an unregistered signature suite. Registering S-0x0002, as the prompt
   asks, changes what that object means. The vector now uses 0xff01
   (private use). Every other existing vector file is byte-identical.
2. **The trial vectors are in their own files** (`vectors/trial/`), with
   their own keys. Adding them to `keys.json`, `kat.json` or
   `negative.json` would have changed existing files. Spec 15.3 says that a
   library that does not implement a trial suite still conforms.
3. **S-0x0002's tier.** The prompt puts S-0x0002 in the standard range in
   state Proposed. ADR 0057 contradicts itself on that case; ADR 0059
   resolves it (core tier, named admission only). The Inspector reports the
   tier and pinned revision for every trial suite, S-0x0002 included.
4. **HQC pin.** The prompt pins the HQC specification of 2026-10-12. At
   Gate 1 the maintainer accepted v5.1 (2026-11-09, reference `v5.1.0`)
   instead, because the 10-12 text's seed handling matches no
   implementation. HQC was not built.
5. **No suite code for T2 to T5.** See the outcome table. The prompt's
   W-0x8101 and W-0x8103 re-wrap vectors and its stanza-parsing fuzz target
   for the new wrap suites therefore do not exist. T1's fuzzing covers what
   it adds (the declaration and the footer).
6. **Writers' own policy.** ADR 0057 says a writer uses a trial suite only
   if "its own policy admits" it. Neither library has a writer policy. The
   test-build gate is the only writer-side control, and production builds
   cannot write any trial suite.
7. **The generated constants** carry the tier, upstream revision and review
   date, but not the KAT list (it is in the registry).
8. **Versions.** `registry_version` and `spec_version` were not bumped, so
   the existing vector files keep their headers. The trial work was merged
   before 0.2.0 shipped, so it is part of specification 0.2 and registry
   0.2.0 (S-0x0002's history entry and the spec's change log say 0.2).
9. **Rust API.** `Policy::named` (public) now parses `+` combinations and
   the `strict` and `cnsa` bases; in Java the same parsing lives in test
   code. Rust has one `allow_suite(impl Into<SuiteRef>)` method where Java
   has three overloads.

## Recommended next lifecycle state

**S-0x0002: keep Proposed for now. Move it to Active in the next minor
release, once these three things are done:**

1. Add S-0x0002 objects to the interop matrix. Today the vectors show that
   Java and Rust agree byte for byte, but `tools/interop/run.py` does not
   yet write trial suites.
2. Decide how Go handles it. Go can parse S-0x0002 objects but cannot
   verify them: port with circl under an ADR, or keep Go refusing. Under
   Active, Go readers would accept unverified S-0x0002 signatures unless
   the policy requires a signature, as for any signature whose key they do
   not hold.
3. Accept the Rust dependency's audit status (above), or wait for an audit.

The algorithm is a final standard (FIPS 205), and the construction is
S-0x0001's with another signer, so there is no new combiner to review.
Moving to Active keeps the ID (spec 11.4). The default policy would then
accept it, and writers would produce it outside test builds. The cost is
a sign time of about 1.3 s and a 29,792-byte footer, which suits
long-lived archives, not interactive use.

**W-0x8101 and W-0x8103:** stay unregistered until ADR 0055 can be
approved, which means published vectors for the combined KEMs.
**S-0x8101 (MAYO):** unregistered until Bouncy Castle ships round 3.
**S-0x8102 (FAEST):** unregistered.

## When FIPS 207 (HQC) is published

1. Compare FIPS 207 with the pinned HQC v5.1 (2026-11-09 specification,
   reference `v5.1.0`): parameters, the XOF domain separation, the
   seed-based decapsulation key, and the KAT outputs. Any difference in
   behaviour means a new suite ID; W-0x8101 is never redefined.
2. Get NIST's own vectors (ACVP, or the FIPS's KATs). Check them against
   Bouncy Castle and against the pinned reference KAT (SHA-256
   `e5066df4…51095edb`).
3. Wait for a Bouncy Castle release that cites FIPS 207 and passes those
   vectors. Pin it under ADR 0022 (`ProviderPinTest`).
4. The combiner question stays open: FIPS 207 standardizes HQC, not its
   hybrid with P-384. W-0x8101 still needs published vectors for the
   combined KEM (a concrete instance in draft-irtf-cfrg-hybrid-kems or
   concrete-hybrid-kems, or an HPKE KEM codepoint with vectors in
   draft-ietf-hpke-pq) before ADR 0055 can be approved.
5. Then register the HQC hybrid. Before FIPS 207, it gets an
   Optional-tier experimental ID (ADR 0057). After FIPS 207 and the hybrid
   vectors, it gets a standard-range ID through spec 11.4. Re-check the
   size limits (ADR 0056) at that point.
6. Update the survey's HQC rows and the registry's `review_date`.
