<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Releasing post

A release is one `vX.Y.Z` tag. `.github/workflows/release.yml` (ADR 0051)
then runs CI and the RustSec check on the tagged commit, builds the Java
jars, the Rust crates and the `post` binaries, writes one CycloneDX SBOM per
package (ADR 0052), attests every file with Sigstore, and makes a draft
GitHub release. It then waits in the `release` environment for your
approval before it publishes to Maven Central and crates.io and tags the Go
module (`go/vX.Y.Z`). Nothing is published without that approval.

Versions: while post is at 0.x, the libraries' `MAJOR.MINOR` is the
specification version they implement, and all libraries share one version
(`tools/release/release.py check` enforces both).

## One-time setup

Do these once, before the first release. Until they are done, tag builds and
dry runs work, and each publish job stops at its first step naming the
missing secret.

### 1. The `release` environment

In the repository's **Settings, Environments**, create an environment named
exactly `release`:

- **Required reviewers:** add yourself (and any co-maintainer). Leave
  "Prevent self-review" off if you are the only reviewer.
- **Deployment branches and tags:** "Selected branches and tags", with one
  tag rule `v*`. Publish jobs then cannot run from a branch.
- Add the secrets below as **environment secrets** of `release`, not as
  repository secrets, so only the approved publish jobs can read them.

| Secret | What it holds |
| --- | --- |
| `MAVEN_CENTRAL_USERNAME` | The username part of a Central Portal user token |
| `MAVEN_CENTRAL_PASSWORD` | The password part of that token |
| `MAVEN_SIGNING_KEY` | The ASCII-armored PGP secret key that signs the Maven publication |
| `MAVEN_SIGNING_PASSWORD` | Its passphrase |
| `CARGO_REGISTRY_TOKEN` | A crates.io API token |

Attestations need nothing: the workflow's jobs ask for `id-token: write` and
`attestations: write` themselves. (On a private repository they need a paid
plan, and the Arm Linux runner is not free; post is public.)

### 2. Maven Central (Central Portal)

1. Create an account at <https://central.sonatype.com>.
2. Under **Namespaces**, add `com.codeheadsystems` and verify it with the DNS
   TXT record the portal gives you on `codeheadsystems.com`.
3. Under **Account, Generate User Token**, create a token and store its two
   parts as `MAVEN_CENTRAL_USERNAME` and `MAVEN_CENTRAL_PASSWORD`.

The workflow uploads with the Portal Publisher API
(`/api/v1/publisher/upload`, `publishingType=AUTOMATIC`): once the bundle
validates, Central publishes it. Nothing can be removed from Central
afterwards.

### 3. The PGP signing key

Central requires a PGP signature on every file and checks it against a
public key server.

```sh
gpg --quick-gen-key 'post release signing <EMAIL>' ed25519 sign 3y
gpg --list-keys --with-fingerprint 'post release signing'
gpg --armor --export-secret-keys FINGERPRINT > signing-key.asc   # -> MAVEN_SIGNING_KEY, then delete the file
gpg --keyserver keyserver.ubuntu.com --send-keys FINGERPRINT
gpg --keyserver keys.openpgp.org --send-keys FINGERPRINT          # confirm the e-mail it sends
```

Publish the fingerprint where users can check it independently of the key
servers: add it to `SECURITY.md` (and the project website, if any). Keep a
revocation certificate and a backup of the secret key offline. To rotate,
publish the new key the same way and update the secret and `SECURITY.md`
in the same change.

### 4. crates.io

1. Log in at <https://crates.io> with the GitHub account that should own the
   crates, and verify an e-mail address.
2. Create an API token scoped to `publish-new` and `publish-update`. For the
   first release it cannot be limited to crate names that do not exist yet;
   afterwards, replace it with one limited to `post-envelope` and
   `post-cli`. Store it as `CARGO_REGISTRY_TOKEN`.
3. After the first publish, consider crates.io trusted publishing (OIDC) to
   replace the token (a change to ADR 0051).

### 5. Before the move to `github.com/codeheadsystems/post`

The repository URL appears in: `rust/Cargo.toml` (`repository`),
`java/post/build.gradle.kts` (`repositoryUrl`), `go/go.mod` and the Go
module's own imports (the module path), and links in `README.md`,
`go/README.md`, `rust/post-envelope/README.md` and
`rust/post-envelope/src/lib.rs`. The workflows use `github.repository`.
A Go tag published under the old path stays there for good (ADR 0051): if
the move is close, decline the Go publish job and release the Go module
after the move.

## Each release

1. **Upstream checks.** Run every check in the README's "Upstream checks"
   and update its "last checked" date. Handle or record any change first.
2. **Versions.** If the version changes, set it in
   `java/post/build.gradle.kts`, `rust/post-envelope/Cargo.toml`,
   `rust/post-cli/Cargo.toml` (its `version` and its `=` requirement on
   `post-envelope`), then `cargo update --workspace` in `rust` and
   `cargo update -p post-envelope` in `rust/fuzz`. A new specification
   version also means the registry's `spec_version` (with an ADR).
3. **Changelog.** Write the version's section in `CHANGELOG.md` and replace
   `Unreleased` with the date. The release notes are that section, after the
   pre-1.0 notice the workflow adds.
4. **Check locally:**
   ```sh
   python3 tools/release/release.py check --ref refs/tags/vX.Y.Z --notes /tmp/notes.md
   (cd java && ./gradlew build :post:publishMavenPublicationToStagingRepository)
   (cd rust && cargo publish --dry-run --locked -p post-envelope -p post-cli)
   ```
   Merge to `main` and wait for CI and the advisories check to pass.
5. **Optional rehearsal:** push a test tag (`git tag vX.Y.Z-test.1 && git push
   origin vX.Y.Z-test.1`). It builds and attests everything and makes a draft
   pre-release; it never publishes. Delete the draft and the tag afterwards.
6. **Tag** the release commit on `main`:
   `git tag -a vX.Y.Z -m "post X.Y.Z" && git push origin vX.Y.Z`.
7. **Check the draft.** When the build jobs finish, open the draft release
   and download a few files. Verify them:
   ```sh
   gh attestation verify post-X.Y.Z.jar --repo OWNER/post
   gh attestation verify post-X.Y.Z.jar --repo OWNER/post --predicate-type https://cyclonedx.org/bom
   gh attestation verify post-X.Y.Z-x86_64-unknown-linux-musl.tar.gz --repo OWNER/post
   sha256sum -c SHA256SUMS
   ```
8. **Approve.** In the workflow run, review the three waiting deployments
   (Maven Central, crates.io, Go tag) and approve them. Each publish job
   rebuilds and refuses to publish anything that is not byte for byte the
   attested build.
9. **Confirm** the packages: `com.codeheadsystems:post` on
   <https://central.sonatype.com> (it can take 30 minutes to reach Maven
   Central), `post-envelope` and `post-cli` on crates.io, and
   `go list -m MODULE@vX.Y.Z`.
10. **Publish the draft release** on GitHub.

If a publish job fails, fix the cause and re-run the failed job, or re-run
the workflow by hand from the `vX.Y.Z` tag with dry-run off. A version that
reached Maven Central or crates.io cannot be replaced: release a new patch
version instead (and yank the crate if it is harmful).
