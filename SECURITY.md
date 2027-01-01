<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Security policy

post is cryptographic software. We treat every report seriously and we would
rather hear about a false alarm than miss a real problem.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security
problem.**

Report it privately through GitHub's private vulnerability reporting: open the
repository's **Security** tab and choose **Report a vulnerability**. This
creates a draft security advisory visible only to the maintainers.

Please include:

- what is affected: the specification, the registry, the vectors, or a
  specific library (language and version or commit);
- a description of the problem and its impact;
- steps or a test case that reproduce it, if you have one;
- whether you plan to publish, and when.

## What to expect

- We acknowledge a report within 3 working days.
- We send an initial assessment within 10 working days.
- We aim to publish a fix and an advisory within 90 days of the report, sooner
  for problems that are being exploited. We coordinate the date with you.
- We credit reporters in the advisory unless you ask us not to.

## Scope

In scope:

- flaws in the format or key schedule in `/spec` (for example a downgrade,
  splicing or commitment failure);
- a library accepting an object the specification says to reject, or releasing
  plaintext before authentication;
- side channels in the format layer (for example a non-constant-time MAC
  comparison, or errors that reveal which check failed);
- incorrect registry entries or vectors.

Out of scope: weaknesses in the underlying primitives themselves (ML-KEM,
ML-DSA, SLH-DSA, ECDH, AES-GCM, SHA-2). Report those to the provider (for example Bouncy
Castle) and to us if post needs to respond.

## Algorithm emergencies

When cryptanalysis breaks or seriously weakens an algorithm a suite depends on,
the registry's emergency path applies: a patch release can move an Active
suite straight to **Withdrawn**. The registry records the reason and links the
advisory, and the upgrade tooling flags affected objects for priority upgrade.
See [`adr/0012-deprecation-window.md`](adr/0012-deprecation-window.md).

## Supported versions

The latest 0.x release and `main` receive fixes. A fix ships as a new
release, so upgrade to it. Releases are pre-1.0: do not protect real data
with them. The support policy for older versions will be published with 1.0.

## Known limitations

- **S-0x0002 (SLH-DSA-SHAKE-256s) in Rust is unaudited.** The Rust library and
  the `post` command use the `slh-dsa` crate, version 0.2.0. It has had no
  independent audit and makes no constant-time claim, so do not sign with it
  where an attacker can measure timing. Verification uses no secrets. Java
  uses Bouncy Castle. S-0x0001 (ML-DSA-87) is the recommended signature suite.
  See [ADR 0061](adr/0061-slh-dsa-shake-256s-active.md).
- **Java cannot erase expanded hybrid recipient keys.** For W-0x0001 (the
  default) and W-0x0002, Bouncy Castle 1.87 expands the recipient's seed into a
  private key object that it gives no way to erase. This happens when a key is
  created and each time an object is opened, and the copy stays in memory until
  it is garbage collected and overwritten. It matters if an attacker can read
  the process's memory, a heap dump or swap. post erases its own copy of the
  seed when the key is destroyed. W-0x0003 is not affected.
- **Go 0.2.0 can return an object whose S-0x0002 signature it cannot check.**
  With a custom policy whose allowed states include Proposed, Go 0.2.0 treats
  the object as one whose signer it does not know: it returns the plaintext,
  and `VerifiedSigner` reports no signer. A policy that requires a signature
  still refuses the object, and every preset policy refuses the suite. Go
  0.3.0 refuses such objects under every policy. Until you upgrade, do not
  pass `StateProposed` to `WithAllowedStates`, and use `WithRequireSignature`
  if you rely on signatures.

## Verifying releases

Every release file on GitHub, the Maven Central jars and the crates.io
crates are built by the release workflow, which attests them with build
provenance and a CycloneDX SBOM (ADR 0051, ADR 0052). Check a file you
downloaded with a current `gh`:

```sh
gh attestation verify post-X.Y.Z.jar --repo codeheadsystems/post --source-ref refs/tags/vX.Y.Z
sha256sum -c --ignore-missing SHA256SUMS
```

The Maven Central publication is also PGP-signed, with the codeheadsystems
organization's release key (ADR 0054). Go modules are covered by the Go
checksum database.
