<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Moving S-0x0002 to Active: survey

Step 1, 2026-12-31, at commit `9335414`. The decisions are in ADR 0061. This
report has the evidence, the list of places to change, and what the
maintainer has to decide about ADR 0058.

## The Go trap, reproduced

A throwaway Go test read `trial-s0002-single-chunk` with one bit of its
signature flipped, holding only the recipient key. The registry state was
changed with a build overlay, so nothing in the repository changed.

| Policy | State Proposed (today) | State Active |
| --- | --- | --- |
| `DefaultPolicy` | `policy` | **100 bytes of plaintext, no error** |
| `StrictPolicy` | `policy` | **plaintext, no error** |
| `UpgradeSourcePolicy` | `policy` | **plaintext, no error** |
| `WithSignatureSuites(SignatureSLHDSAShake256s)` | `policy` | **plaintext, no error** |
| `WithAllowedStates(StateProposed, StateActive)` | **plaintext, no error** | **plaintext, no error** |
| `WithRequireSignature(true)` | `policy` | `key-unavailable` |
| `CNSAPolicy` | `policy` | `policy` |

- The fifth row is a gap in the released 0.2.0. It needs a custom policy that
  accepts Proposed suites.
- Go has no `allow:<suite>` setting, although ADR 0057 says it should.
  `WithSignatureSuites` is its nearest "explicit allow entry", and the Step 2
  tests will use it. ADR 0061 drops the requirement, because Go implements no
  trial suite.

**A related trap: JWK Sets.** Go rejects a whole JWK Set that contains one
SLH-DSA key (`format`), and so loses every other key in it. Go 0.2.0 already
does this. It matters once people publish such keys. ADR 0061 proposes that Go
skip them.

## Where "trial suite" is decided

Three places in Java and one in Rust test `tier != core || upstream recorded`.
All become `tier != core || state == proposed`:

| Place | Effect today if S-0x0002 were Active |
| --- | --- |
| `Writing.java:54` `isTrial` | Production writers refuse it as "test only" |
| `Policy.java:149` `checkSuite` (its own copy of the rule) | Every policy that does not name it refuses it |
| `HeaderInfo.java:91` `trial` (its own copy) | The Inspector reports it as a trial suite |
| `policy.rs:155` `SuiteRef::is_trial`, used at `policy.rs:329`, `encrypt.rs:45` and `inspect.rs:104` | The same three effects |

Java will have one predicate instead of three.

Already correct, because they use the state: `registry.schema.json` (`common`,
the `if` clause), `GenerateRegistry.java:117`, and
`post-registry-gen/src/lib.rs:109`. Only their comments about "trial suites"
change. The Go generator ignores the tier and the metadata.

## Other places that need work

| Place | Problem |
| --- | --- |
| `post-cli/src/keygen.rs:153` | **Writes `"alg": "ML-DSA-87"` for every signer key.** Once Active, `keygen --suite S-0x0002` would write a key file that no reader accepts. |
| `post-cli` `keygen.rs`, `encrypt.rs`, `decrypt.rs` | Messages name S-0x0001 or ML-DSA-87 as the only signature suite |
| `tools/interop/run.py:140` | Writes `ML-DSA-87` as `alg` for every signer key |
| `go/helpers_test.go`, `go/internal/cmd/post-interop` | Load the keys in `keys.json`; must cope with S-0x0002 signers |
| `BodyFuzzTarget.java:30` | Reads under `allow:S-0x0002` and writes with the test switch; neither is needed any more |
| `TrialSuiteTest.java`, `tests/trial.rs` | Assert today's refusals. They become tests of the Active suite, plus tests of the admission rule on made-up attributes |
| Spec 3, 6.7, 7.1, 7.3, 8.5, 11.2, 11.3, 15.1, 15.2, 15.3, appendices A and C | Call S-0x0002 a trial suite, or need the new rules |
| `spec/threat-model.md` section 4 | Lists ML-DSA as the only signature assumption |
| README, SECURITY.md, `vectors/README.md`, `go/README.md`, `rust/post-cli/README.md`, CHANGELOG | Do not describe the suite as usable, or lack the Rust caveat |
| `registry_version`, `spec_version`, library versions | Must agree at 0.3 (`tools/release` checks). The version members at the top of every vector file change; no vector does |

The prompt mentions `encrypt --signer`. The option is `--sign FILE`;
`--signer KID` belongs to `post upgrade`. Step 2 keeps both names.

## Vectors

| Today | Policy and result today | Becomes |
| --- | --- | --- |
| `trial-s0002-empty`, `-single-chunk`, `-multi-chunk` | `allow:S-0x0002`, reads | policy `default` |
| `trial-s0002-neg-default-policy` | `default`, `policy` | Removed: now reads. The three known-answer vectors under `default` replace it |
| `trial-s0002-neg-upgrade-source` | `upgrade-source`, `policy` | Removed: now reads. The upgrade vector replaces it, with `source_policy` `upgrade-source` |
| `trial-s0002-neg-optional-tier-switch` | `optional-tier`, `policy` | Removed: now reads. Tests of the admission rule replace it |
| `trial-s0002-neg-allow-experimental` | `allow-experimental`, `policy` | Removed: now reads. Tests of the admission rule replace it |
| `-wrong-recipient-key`, `-corrupted-kem-ciphertext`, `-corrupted-signature`, `-truncated-signature` | `allow:S-0x0002` | policy `default`, same error |
| `-wrong-signer-key` | `require-signature+allow:S-0x0002`, `key-unavailable` | policy `require-signature`, same error |
| `trial-s0002-rewrap-to-s0001` | source policy `upgrade-source+allow:S-0x0002` | source policy `upgrade-source` |

- The four removed vectors share one object. It stays in the file, as the
  object of `-wrong-recipient-key`.
- In Go, every object in the file must give `policy`. That is a stronger test
  than the four removed ones.
- The random inputs of a vector are derived from its ID. Renaming the IDs
  would change the bytes, so the generator keeps the old label for
  derivation.

## Measurements

AMD Ryzen 7 7840U. Java is from `reports/optional-suites-trial.md`. Rust is
`slh-dsa` 0.2.0 on its own, release build, mean of 5 runs (50 for verify).

| SLH-DSA-SHAKE-256s | Java | Rust |
| --- | --- | --- |
| Derive the key from its seed | 109 ms | 98 ms |
| Sign | 1371 ms, including the derivation | 1186 ms |
| Verify | 1.7 ms | 1.6 ms |

Rust already derives the key once, when it is loaded. Java can skip the
derivation without holding any new secret (ADR 0061).

`post upgrade run` with an S-0x0002 signer costs at least 1.2 s per object, so
about 20 minutes per 1000 objects. The tool should say so before it starts.
The note goes to standard error, before the JSON report, so that scripts that
read the last line still work.

## What ADR 0058 (two signatures) needs from the maintainer

**Answered on 2026-12-31:** points 1, 2 and 4, each as recommended (ADR 0058).
Points 3 and 5 are open.

It must be settled before 1.0 freezes format 1. ADR 0044 holds 1.0 until the
HPKE drafts are RFCs, so there is time, but the format 1 vectors and all three
libraries change with it. With S-0x0002 Active, the pair ML-DSA-87 and
SLH-DSA-SHAKE-256s becomes usable.

1. **A list, a composite suite, or stay with one signature?**
   Recommended: the list. A composite would be a home-made construction.
2. **What does Go do with an object signed with both?** This question is new,
   and comes from ADR 0061. If one unimplemented suite in the list is enough
   to refuse, Go cannot read any dual-signed object. If Go may verify ML-DSA-87
   and ignore the other, the sender's "both" is silently weakened.
   Recommended: refuse, and accept that dual signatures wait for Go support
   wherever Go readers matter.
3. **Who enforces "both"?** As written, only a reader whose policy names both
   suites does. A reader holding one key verifies one signature and succeeds.
   Recommended: keep that, but report which signatures were verified and which
   were not.
4. **At most one signature per suite?** As written, yes. That rules out two
   ML-DSA-87 signers on one object, for example during a signer key rotation
   or for a countersignature. Recommended: keep it. Relaxing it later needs a
   new format version, so decide on purpose.
5. **May an upgrade keep only one of two signatures?** Every signature breaks
   when the header changes. Recommended: refuse unless the operator supplies a
   signer for each, or says which to drop (ADR 0043 applied per signature).

Answers to 1, 2 and 4 fix the wire format. Answers to 3 and 5 only affect
policy and tools, and can follow.
