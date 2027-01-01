<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Moving S-0x0002 to Active: report

2026-12-31, branch `slh-dsa-active`, for release 0.3.0. The decisions are in
ADR 0061 and the evidence behind them in
[`slh-dsa-active-survey.md`](slh-dsa-active-survey.md). Nothing has been pushed,
tagged or published.

## What changed

| Commit | Change |
| --- | --- |
| `bfb7205` | Go refuses every suite it does not implement, whatever the state or policy |
| `b5bfefa` | Go skips keys of a left-out signature suite in JWK Sets; spec 8.5 |
| `524b69a` | Java and Rust: a suite is on trial only if its tier is not core or its state is Proposed |
| `660431b` | Java signs without re-deriving the SLH-DSA key |
| `384e5e6` | `post keygen` and the tools write the signer's real `alg` |
| `7c4e28f` | S-0x0002 is Active: registry, spec 0.3, vectors and versions |
| `7b57956` | `post` signs, verifies and upgrades with S-0x0002, and says that signing is slow |
| `2f739e2` | Interop: Java and Rust in both directions, and Go refuses |
| `3cff722`, `cbf361a` | README, SECURITY.md, changelog, library READMEs, RELEASING.md |
| `e037b49`, `0cc9087` | Java erases expanded signer keys, and W-0x0003 recipient keys, after use |

The Go refusal came before the registry change, so in no commit does a preset
Go policy accept an S-0x0002 signature that nobody checked.

## Evidence

- **Go tests before the fix:** 30 of 60 decrypt cases failed with the suite
  Proposed, and 50 of 60 with it Active. The typical failure was 100 bytes of
  plaintext and no error for a corrupted signature. All pass now.
- **Vectors:** compared with `16912c2`, every existing vector is unchanged.
  Only the version members at the top of the files differ. Every S-0x0002
  object keeps its bytes.
- **Suites:** Java, Go (with and without the format 1 tag) and Rust pass.
  Regenerating the vectors and the registry code changes nothing.
- **Interop:** 692 objects read, 18 reads failed as expected, 36 `policy`
  refusals (30 on decrypt, 6 of an upgrade source) and 10 refusals to write.
  With Go's list deliberately wrong, the matrix failed with 11 problems.
- **Upgrade drill, licences, REUSE and release-tool tests** pass.
- **Fuzzing**, 10 minutes each at `7c4e28f`, no findings: header parser and
  body reader in Java, Go and Rust, and Go's JWK reader. Only Java library code
  has changed since. The Java body reader was fuzzed again for 10 minutes at
  `0cc9087`, and the interop matrix rerun, with no findings.
- **Review:** an independent review of the branch found no serious defect. Its
  two documentation points are fixed.

## Deviations from the prompt

- `encrypt --signer` in the prompt is `encrypt --sign`. The option names did
  not change.
- Go has no `allow:<suite>` setting. The explicit allow entry is tested with
  `WithSignatureSuites`.
- Go re-wrap and header transform resolve the new recipients' and signer's
  keys before they read the source, as before. No key of the source is looked
  up. Spec 15.3 says this is allowed; ADR 0061 did not spell it out.
- Go's list also guards its key constructors and its writer.
- The S-0x0002 vector file has the format name `post-suite` and no `keys`
  member.
- New vector `s0002-neg-cnsa-policy`.
- The upgrade drill has no S-0x0002 objects, because every library must read
  everything in its store.
- The Rust fuzz lockfile was stale and was brought in line with the main one.

## Open issues

1. **Release notes.** The changelog has the warnings. Install lines and the
   website still name 0.2.0, the published release. RELEASING.md changes them.
2. **Go 0.2.0 gap.** Under a custom Go policy that allows Proposed suites, an
   object signed with S-0x0002 is read as one with an unknown signer. A policy
   that requires a signature still refuses it. 0.3.0 fixes it, and SECURITY.md describes it. Whether
   to publish an advisory or a 0.2.1 is the maintainer's decision.
3. **Java hybrid recipient keys.** Bouncy Castle 1.87 gives no way to erase the
   expanded private keys of W-0x0001 and W-0x0002 (SECURITY.md). Signer keys
   and W-0x0003 keys are now erased. The fix belongs in Bouncy Castle; a test
   fails when a new version makes it possible.
4. **JWK Sets and wrap suites.** A registered wrap suite that a library leaves
   out would still reject a whole set. No such suite exists.
5. **Shared JWK vectors.** `jwk.json` has no set with an S-0x0002 key, because
   Go reads it differently. Each library tests its own behaviour.
6. **ADR 0050** still names ML-DSA-87 as the only signature suite, and does not
   mention `note: ` lines.
7. **Accepted, not implemented:** ADR 0058 (signature list, before 1.0 freezes
   format 1) and ADR 0062 (planned end dates).
8. **ADR 0063** asks the maintainer to put three questions to NIST and the HPKE
   working group.
