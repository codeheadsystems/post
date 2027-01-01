<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Changelog

One section per release, newest first. The release workflow puts the
section for the tagged version into the GitHub release notes, after a notice
that the format is pre-1.0 (ADR 0044, ADR 0051). Before tagging, replace
`Unreleased` with the release date, as in `## 0.2.0 (2026-12-31)`; the
workflow refuses to publish without a heading of that form.

Versions: the libraries' `MAJOR.MINOR` is the specification version they
implement (libraries 0.2.x implement specification 0.2).

## 0.3.0 (Unreleased)

- Specification 0.3, registry 0.3.0. Signature suite S-0x0002
  (SLH-DSA-SHAKE-256s) is Active: the Java and Rust libraries write it, and
  their policies accept it, except `cnsa`. The Go library leaves it out and
  refuses objects that use it under every policy (ADR 0061). The wire format
  is unchanged. Its vectors moved to `vectors/s-0x0002.json`.
- **Before you sign with S-0x0002:**
  - ML-DSA-87 (S-0x0001) stays the recommended suite. S-0x0002 is for
    long-lived archives. Signing takes 1 to 1.4 seconds per object, and a
    signature is 29,792 bytes.
  - The Rust library and `post` use the `slh-dsa` crate 0.2.0, which is
    unaudited and makes no constant-time claim.
  - Upgrade every reader first. 0.2 readers report `policy` for these objects
    by default, `post` 0.2 has no option to accept them, and Go refuses them
    in every version.
  - Do not put S-0x0002 keys into a JWK Set that Go 0.2 reads: it rejects the
    whole set. Go 0.3 checks such keys and skips them.
  - Keep the signing key. Moving an object to format 1, planned for 1.0,
    needs a new signature; without the key, the upgrade can only drop it.
- **Default policies now accept a second signature suite.** To accept only
  ML-DSA-87, restrict the policy's signature suites.
- **Security fix, Go:** the library refuses every suite it does not implement,
  whatever the policy. If a custom policy's allowed states included Proposed,
  Go 0.2.0 treated an object signed with S-0x0002 as one with an unknown
  signer: it returned the plaintext and reported no verified signer. Policies
  that require a signature, and every preset policy, refused such objects.
- **Java: check how you write streams.** If the source of the plaintext fails
  inside `try (OutputStream out = encryptor.encrypt(...))`, Java still closes
  the stream, which completes a valid, signed object with only part of the
  plaintext. The documentation showed this pattern. `encrypt(OutputStream)` now
  returns the public class `EncryptingOutputStream`; call its `abort()` inside
  the try block when the source fails, as the README shows. After a failed
  write or flush, the stream no longer completes the object. Source code
  compiles unchanged; code compiled against 0.2 must be recompiled (ADR 0064).
- Java: creating a `SignerPrivateKey` erases the expanded private key that it
  derives to compute the public key. It used to stay in memory until garbage
  collected. The seed was and is erased by `destroy()`.
- Java: the expanded ML-KEM private key of a W-0x0003 recipient is erased after
  the key is made and after each stanza is opened. Bouncy Castle 1.87 offers no
  way to erase the hybrid keys of W-0x0001 and W-0x0002 (see SECURITY.md).
- A suite is a trial suite only if its tier is not `core` or its state is
  Proposed. Recording an upstream revision no longer makes it one, so
  S-0x0002 is no longer reported as a trial suite, and naming it in
  `allowSuite` or `allow_suite` has no effect.
- `post`: `keygen`, `encrypt`, `decrypt`, `inspect` and `upgrade` work with
  S-0x0002 keys and signatures. `encrypt` and `upgrade run` print a `note: `
  line on standard error before signing with it, since each signature takes
  about a second.
- **Security fix, `post upgrade run`:** someone who can write to the store
  could redirect the runner with links. Its journal and audit log followed
  symbolic links, so lines could be appended to files outside the store, and
  the owner and permissions of a result were set by name, which a swapped link
  could turn on another file. The runner now refuses state files that are
  links, and works on the files it opened. A store should still be writable
  only by trusted users while it is upgraded. An audit log that `--audit-log`
  names outside the store may still be a link.
- `post`: control characters and Unicode bidirectional controls in printed
  text, such as file names and strings from key files, appear as `\uXXXX`.
  Parsed JSON values do not change, and neither does decrypted plaintext.
- `post`: an option's value may start with `--`. A `kid` is base64url, so
  about one key in 4,096 has a `kid` that starts with `--`; `--to` and
  `--signer` refused such keys as a missing value (exit status 2).

## 0.2.0 (2026-12-12)

The first published release: specification 0.2, registry 0.2.0, and the
Java, Go and Rust libraries with the `post` command.

- Specification 0.2 with `format_major = 0`; `format_major = 1` is defined
  as a test-only preview of 1.0 (ADR 0039), which default builds cannot
  write.
- Wrap suites W-0x0001 (MLKEM1024-P384), W-0x0002 (MLKEM1024-P384 with a
  pre-shared key) and W-0x0003 (ML-KEM-1024); content suite C-0x0001
  (AES-256-GCM); optional ML-DSA-87 signatures (S-0x0001). The test-only
  W-0x8001 is withdrawn (ADR 0041).
- Upgrades: re-wrap, header transform and re-encrypt (ADR 0040), and the
  `post upgrade` runner (ADR 0042).
- The `post` command: `keygen`, `encrypt`, `decrypt`, `inspect` and
  `upgrade` (ADR 0050).
- Strict JWK and JWK Set readers in the Java and Go libraries and the
  `post` command (ADR 0048, ADR 0049). The Rust library does not read JWKs
  yet; Rust programs load keys from their seeds.
- Release engineering: packages for Maven Central and crates.io, a Go
  module tag, `post` binaries, CycloneDX SBOMs and build provenance
  attestations (ADR 0051, ADR 0052).
- Trial suites (ADR 0057): every registry entry has a tier, and trial
  suites record their upstream revision, known-answer files and a review
  date. Reader policies gain an allow-list (`allowSuite` in Java,
  `allow_suite` in Rust) and an Optional-tier switch; no preset admits a
  trial suite, and `allowExperimental` no longer admits one. Only test
  builds write trial suites. The Java and Rust inspectors and
  `post inspect` report a trial suite's tier, state, pinned revision and
  review date. Named policies combine with `+`, for example
  `require-signature+allow:S-0x0002`.
- Signature suite S-0x0002, SLH-DSA-SHAKE-256s (FIPS 205), as a Proposed
  trial suite in Java (Bouncy Castle) and Rust (`slh-dsa` 0.2.0): refused
  by every policy that does not name it, and written only by test builds
  (ADR 0059). Its vectors are in `vectors/trial/`. The Go library does not
  implement it and refuses such objects.
- Proposed, not implemented: a hybrid combiner for HQC and FrodoKEM, on
  hold until published vectors exist (ADR 0055); size limits for large KEM
  ciphertexts (ADR 0056); a signature list for two signatures in format 1
  (ADR 0058).
