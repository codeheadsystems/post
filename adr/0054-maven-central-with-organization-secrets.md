<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0054. Publish to Maven Central with the codeheadsystems organization's secrets

- **Status:** Accepted; supersedes ADR 0051's Maven Central secrets (environment secrets `MAVEN_*`) and its in-memory PGP signing
- **Date:** 2026-12-11
- **Related:** ADR 0051, ADR 0052, `RELEASING.md`

## Context

The repository moved to `github.com/codeheadsystems/post`. The organization
already publishes `com.codeheadsystems` artifacts from hofmann-elimination,
with five organization secrets that post's repository can read:
`CENTRAL_PORTAL_USERNAME` and `CENTRAL_PORTAL_PASSWORD` (a Central Portal
user token for the namespace) and `GPG_PRIVATE_KEY` (base64 of the exported
secret key), `GPG_PASSPHRASE` and `GPG_KEY_ID`. ADR 0051 instead expected a
post-only key and token as environment secrets of `release-maven`, so that
only the approved publish job could read them. The maintainer decided on
2026-12-11 that post publishes with the organization's secrets, as
hofmann-elimination does.

Gradle's in-memory signatory (`useInMemoryPgpKeys`) takes an ASCII-armored
key, and its key ID argument is parsed as a 64-bit number, so it cannot take
a fingerprint. `GPG_KEY_ID` may be either; gpg accepts both.

## Decision

- The `release-maven` jobs read the five organization secrets. No other job
  names them.
- `tools/release/import-signing-key.sh` imports `GPG_PRIVATE_KEY` into a new
  GnuPG home, checks that `GPG_KEY_ID` names a secret key in it and that
  `GPG_PASSPHRASE` unlocks it, and fails by secret name otherwise.
- Gradle signs with the gpg command (`useGpgCmd`), as hofmann-elimination
  does, when `signing.gnupg.keyName` is set. The workflow writes the gpg
  settings to the Gradle user home's `gradle.properties` (not the command
  line), escaped as `java.util.Properties` reads them
  (`tools/release/signing-properties.py`), and removes them and the GnuPG
  home after the build.
- A manual run of the release workflow from a `v*` tag with
  `check-maven-credentials` on runs a `release-maven` job that imports the
  key, checks that the public key is on keyserver.ubuntu.com and
  keys.openpgp.org and has not expired, and asks the Central Portal,
  read-only, whether the version is published. It checks both secrets
  before a release without publishing.
- A secretless `rebuild-check` job runs on every run, rehearsals included:
  it rebuilds the jars and crates on a fresh runner and compares them byte
  for byte with the attested ones, as the publish jobs do. The publish jobs
  need it, so a rehearsal shows that the real run's rebuild will match.
- A `verify-attestations` job, with read permissions only, runs
  `gh attestation verify` on every release file before any approval is
  asked for: build provenance from `release.yml` for the run's tag, and an
  SBOM attestation for the jar, the crates and the binaries. The
  maintainer's local check (`RELEASING.md` step 7) becomes optional, since
  Ubuntu's `gh` package has no `attestation` command.
- `RELEASING.md` approves `release-maven` first, then `release-crates`, then
  `release-go`: Maven Central's validation is the one step no rehearsal can
  run, and while nothing is published the version can still be re-tagged.
- The rest of ADR 0051 stands: the three environments with required
  reviewers and a `v*` tag rule, the byte-for-byte check against the
  attested build, the one Portal upload.

## Consequences

- Isolation is weaker than ADR 0051's. GitHub hands organization secrets to
  any job in any workflow of the repository that names them, with no
  approval. Anyone who can push a workflow to a branch of post (or of any
  other repository the secrets are shared with) can read the signing key
  and the token. Pull requests from forks do not get secrets. The
  environment approval still gates the publish itself, and the tag ruleset
  of `RELEASING.md` still matters.
- post's Maven artifacts are signed with the organization's key, not a
  post-only key. `SECURITY.md` should give that key's fingerprint, and a key
  rotation is an organization change that affects every project using it.
- A token with publish rights for all of `com.codeheadsystems` is reachable
  from this repository.
- Nothing to re-enter: the secrets already exist.

## Alternatives considered

- **Keep ADR 0051's environment secrets** with the same values copied into
  `release-maven`: keeps the isolation, but the maintainer re-enters every
  value, and keeps two copies of one key in step.
- **Keep in-memory signing** and turn `GPG_PRIVATE_KEY` into an armored key
  in the workflow: works only if `GPG_KEY_ID` is a short key ID, or the
  primary key signs. The gpg command has neither limit.
