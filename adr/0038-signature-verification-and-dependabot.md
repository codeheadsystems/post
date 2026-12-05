<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0038. Verify Java dependency signatures, and let Dependabot propose updates

- **Status:** Accepted (by the maintainer, 2026-12-05)
- **Date:** 2026-12-05
- **Related:** ADR 0021, ADR 0022, ADR 0023, ADR 0034, ADR 0037

## Context

The Java build pinned every artifact by SHA-256 in
`java/gradle/verification-metadata.xml`. That protects every build after a
version is pinned, but each version change is trust on first use: someone
regenerates the checksums and should compare them with the publisher's. It
also means every automated version bump fails CI until a person adds the new
checksums, so Dependabot would only ever open failing pull requests.

Gradle can also verify PGP signatures and trust a publisher's key for a whole
group, with no version attached. A new release signed with the same key then
verifies with no metadata change, and only a new publisher or a changed key
needs a person. Maven Central requires signatures on every artifact;
services.gradle.org signs its source distributions.

## Decision

### Signature verification (Java)

- `verify-signatures` is on. Six keys are trusted, each for its publisher's
  group only, with no version:

  | Publisher | Group | Trusted key (fingerprint) |
  | --- | --- | --- |
  | Bouncy Castle | `org.bouncycastle` | `7B121B76A7ED6CE6E60AD51784E913A8E3A748C0` |
  | JUnit team | `org.junit*`, `org.opentest4j`, `org.apiguardian` | `FF6E2C001948C5F2F38B0CC385911F425EC61B51` |
  | Code Intelligence (Jazzer) | `com.code-intelligence` | `D233B6C6E7EDC0866D486C166054D87C226DFDC2` |
  | jspecify (Chris Povirk) | `org.jspecify` | `41CD49B4EF5876F9E9F691DABAC30622339994C4` |
  | JetBrains (Kotlin, IDE sources only) | `org.jetbrains.kotlin` | `6F538074CCEBF35F28AF9B066A0975F8B1127B83` (signing subkey) |
  | Gradle Inc. (Gradle sources, IDE only) | `gradle:gradle` | `F3FF33E96F18AA62DD580F9651FBF517CE6D6B80` (signing subkey) |

- Before a key is trusted, it is checked: every currently pinned artifact
  verifies with it (checked with `gpg` as well as Gradle), the same key signed
  the publisher's earlier releases, and, where the publisher states its key
  on its own site, the fingerprint matches. The `origin` and `reason`
  attributes of each `trusted-key` record what was checked. On 2026-12-05:
  - Bouncy Castle: the key file linked as "Maven Central Signing Key" from
    bouncycastle.org and the bc-java README; signed every release from 1.74.
  - JUnit: the KEYS files of junit-framework, opentest4j and apiguardian.
  - Jazzer: `deploy/maven.pub`, which the Jazzer README names.
  - Kotlin: the release key on kotlinlang.org/docs/security; the trusted
    fingerprint is its signing subkey (binding signature checked).
  - Gradle: gradle.org/keys lists both the key and the signing subkey.
  - jspecify: no jspecify page states a key. The key is on the release
    manager's GitHub account and signed both jspecify releases. jspecify is
    a test-only annotation dependency, so this weaker evidence was accepted.
- The public keys are committed in `java/gradle/verification-keyring.keys`
  (ASCII-armored, so key changes show in a diff) and key servers are
  disabled: builds never reach a key server, and a key missing from the
  keyring fails the build.
- The SHA-256 checksums of the current versions stay. Gradle checks them in
  addition to the signatures; a new version is covered by its signature alone.

### Dependabot

- `.github/dependabot.yml` proposes weekly updates for Gradle (`/java`), Cargo
  (`/rust` and `/rust/fuzz`) and GitHub Actions. Go has no dependencies.
- Every update waits 7 days after its release (`cooldown`); security updates
  do not wait.
- The RustCrypto crates are grouped, because they move together.
- A Bouncy Castle update fails `ProviderPinTest` by design (ADR 0022): a
  maintainer reviews the provider conformance results and the vector
  regeneration, then updates the pin in the same pull request.
- Dependabot cannot add a DCO `Signed-off-by`. The maintainer signs off when
  merging (CONTRIBUTING.md).

## Consequences

- Routine Java updates from a publisher whose key is trusted pass CI with no
  metadata change.
- A new dependency, a new publisher, a rotated key or an unsigned artifact
  fails verification until a maintainer checks the key and adds it to the
  keyring and the trusted keys (CLAUDE.md). This is the review the old
  process asked for on every update, now needed only when trust changes.
- Trusting a key for a group trusts anything that key signs in that group. If
  a publisher's key is stolen, a malicious release would pass until the key
  is revoked and removed here; the cooldown, the tests and review of each
  pull request remain the other defences.
- The Gradle Inc. key was created in August 2026, so its history is short.
  It covers only the source distribution an IDE downloads, never the build.

## Alternatives considered

- **Checksums only:** every version bump needs a person; Dependabot pull
  requests always fail.
- **Trusting sources and javadoc jars by file-name pattern:** less upkeep,
  but leaves the Bouncy Castle sources jar unverified, which the project uses
  as its authority for API checks.
- **Renovate instead of Dependabot:** can run a post-upgrade command to
  regenerate metadata, which is trust on first use again; with signatures it
  is not needed.
