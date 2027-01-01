<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# Releasing post

A release is one `vX.Y.Z` tag. `.github/workflows/release.yml` (ADR 0051)
then runs CI and the RustSec check on the tagged commit, builds the Java
jars, the Rust crates and the `post` binaries, writes one CycloneDX SBOM per
package (ADR 0052), attests every file with Sigstore, and makes a draft
GitHub release. It then waits for your approval, once per environment:
`release-maven` (Maven Central), `release-crates` (crates.io) and
`release-go` (the `go/vX.Y.Z` tag). Nothing is published without the
approval of its environment, and you can approve one and reject another.

Versions: while post is at 0.x, the libraries' `MAJOR.MINOR` is the
specification version they implement, and all libraries share one version
(`tools/release/release.py check` enforces both).

## Upstream checks


No CI job tracks the documents in the README's "Specifications we follow"
table. Do these checks by hand at least once a month, before every release
and before any 1.0 decision. Record the date here and in that table.

Last checked: 2026-12-11.

1. **draft-ietf-hpke-pq:** on its datatracker page, check for a new revision,
   a working group last call, IESG submission or an RFC number. On
   [hpkewg/hpke-pq](https://github.com/hpkewg/hpke-pq), check whether
   `test-vectors.json` has changed since `11b5b954`. If it has, run
   `reports/phase0-evidence/run.sh` against the new file. Look for changes to
   KEMs 0x0051 and 0x0042. A behaviour change means new suite IDs, never a
   redefined one (spec section 3).
2. **hpke-pq test vectors:** there will be no PSK-mode vectors for the
   post-quantum KEMs. Pull request
   [#63](https://github.com/hpkewg/hpke-pq/pull/63) was closed unmerged on
   2026-12-22: its reviewer holds that an implementation that passes the
   RFC 9180 PSK vectors and the post-quantum base vectors is covered. W-0x0002
   keeps relying on those two sets. Follow
   [#64](https://github.com/hpkewg/hpke-pq/pull/64) instead: it makes the
   generated vectors deterministic, so when it merges every vector changes
   without a change in behaviour. Run check 1 against the new file then.
3. **draft-irtf-cfrg-concrete-hybrid-kems:** check for a revision after -04.
   On [its repository](https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems),
   check for changes to the MLKEM1024-P384 construction.
4. **RFC 9180bis (draft-ietf-hpke-hpke):** when it gets an RFC number, compare
   its base and PSK modes with RFC 9180. Then decide in an ADR whether the
   spec cites the new RFC. A behaviour change would also need new suite IDs.
5. **NIST:** check for revisions or errata to FIPS 203, FIPS 204, FIPS 205,
   FIPS 180-4, FIPS 202 and SP 800-38D, and for new ML-DSA and SLH-DSA ACVP
   vectors.
6. **Go's `crypto/hpke`:** check whether a new Go release adds PSK mode. If
   it does, consider replacing `go/internal/hpkepsk` (ADR 0026), and update
   `go/README.md`, which says there is none as of Go 1.27.
7. **SLH-DSA (ADR 0061):** check whether the Rust `slh-dsa` crate has had an
   independent audit, and whether Go's standard library has gained SLH-DSA.
   An audit changes the warnings in `README.md`, `SECURITY.md` and the Rust
   READMEs. Go support is the trigger for implementing S-0x0002 in Go.
8. **1.0 decision:** once draft-ietf-hpke-pq and
   draft-irtf-cfrg-concrete-hybrid-kems are published as RFCs, revisit the
   freeze (ADR 0044).

Provider versions are not on this list. Bouncy Castle and the Rust `hpke` and
RustCrypto crates are pinned (ADR 0022, ADR 0034), and Dependabot proposes
updates to them. Go uses its standard library (ADR 0033), so it follows the Go
release. The provider conformance tests check every update, and a Bouncy
Castle update also fails `ProviderPinTest` until it has been reviewed.

## One-time setup

Done once, on 2026-12-11; kept as the record of what must exist. If any of
it is missing, tag builds and dry runs still work, and each publish job
stops at its first step naming the missing secret. Private vulnerability
reporting must also stay enabled in the repository's security settings:
`SECURITY.md` depends on it.

### 1. The three environments

In the repository's **Settings, Environments**, create three environments
named exactly `release-maven`, `release-crates` and `release-go`. For each:

- **Required reviewers:** add yourself (and any co-maintainer). Leave
  "Prevent self-review" off if you are the only reviewer.
- **Deployment branches and tags:** "Selected branches and tags", with one
  tag rule `v*`. Publish jobs then cannot run from a branch.
- Secrets:

| Environment | Secret | What it holds |
| --- | --- | --- |
| `release-maven` | `CENTRAL_PORTAL_USERNAME` (organization) | The username part of a Central Portal user token |
| `release-maven` | `CENTRAL_PORTAL_PASSWORD` (organization) | The password part of that token |
| `release-maven` | `GPG_PRIVATE_KEY` (organization) | base64 of the exported PGP secret key that signs the Maven publication |
| `release-maven` | `GPG_PASSPHRASE` (organization) | Its passphrase |
| `release-maven` | `GPG_KEY_ID` (organization) | The key ID or fingerprint gpg signs with |
| `release-crates` | `CARGO_REGISTRY_TOKEN` (organization) | A crates.io API token for `post-envelope` and `post-cli` |
| `release-go` | (none) | The job tags with the workflow's own token |

Every release secret is an organization secret of codeheadsystems. The
Maven Central secrets are shared with hofmann-elimination (ADR 0054); only
the `release-maven` jobs name them. `CARGO_REGISTRY_TOKEN` is post's own
(ADR 0060); only the `publish-crates` job names it. In the organization's
**Settings, Secrets and variables, Actions**, each one's repository access
must include `post`, and should include only the repositories that need
it. Do not also create a repository or environment secret of the same
name: GitHub would use that one instead.

The three environments were created on 2026-12-11 with the maintainer as
required reviewer and a `v*` tag rule.

### 2. A tag ruleset

While you are the only person with write access, this can wait until after
the first release; add it before anyone else can push.

The approval is only as good as the tag it approves, and the workflow's own
"commit is on `main`" check runs from the tagged commit's copy of the
workflow, so it is a sanity check, not a control. In **Settings, Rules,
Rulesets**, add a tag ruleset:

- **Target tags:** `v*` and `go/v*`.
- **Rules:** restrict creations, restrict updates and restrict deletions.
- **Bypass list:** the maintainers only (the repository admin role).

Without this, anyone with write access could push a `v*` tag, or a `go/v*`
tag, which publishes a Go version by itself. The `release-go` job creates
`go/vX.Y.Z` with the workflow's `GITHUB_TOKEN`. If your plan lets you add
GitHub Actions to the ruleset's bypass list, do so. Otherwise the job fails
at "Create the go/ tag" when you approve it; then push the tag yourself on
the run's commit and re-run the job, which finds the tag at that commit,
skips creating it and asks the Go proxy to fetch it:

```sh
git tag go/vX.Y.Z COMMIT && git push origin go/vX.Y.Z
```

Attestations need nothing: the workflow's jobs ask for `id-token: write` and
`attestations: write` themselves. (On a private repository they need a paid
plan, and the Arm Linux runner is not free; post is public.)

### 3. Maven Central (Central Portal)

1. Create an account at <https://central.sonatype.com>.
2. Under **Namespaces**, add `com.codeheadsystems` and verify it with the DNS
   TXT record the portal gives you on `codeheadsystems.com`.
3. Under **Account, Generate User Token**, create a token and store its two
   parts as `CENTRAL_PORTAL_USERNAME` and `CENTRAL_PORTAL_PASSWORD`. (Done:
   the organization's secrets.)

The workflow uploads with the Portal Publisher API
(`/api/v1/publisher/upload`, `publishingType=AUTOMATIC`): once the bundle
validates, Central publishes it. Nothing can be removed from Central
afterwards.

### 4. The PGP signing key

Central requires a PGP signature on every file and checks it against a
public key server. post uses the organization's key (`GPG_*`, ADR 0054).
To make a new one:

```sh
gpg --quick-gen-key 'post release signing <EMAIL>' ed25519 sign 3y
gpg --list-keys --with-fingerprint 'post release signing'
gpg --export-secret-keys FINGERPRINT | base64 -w0 > signing-key.b64   # -> GPG_PRIVATE_KEY, then delete the file
gpg --keyserver keyserver.ubuntu.com --send-keys FINGERPRINT
gpg --keyserver keys.openpgp.org --send-keys FINGERPRINT          # confirm the e-mail it sends
```

Publish the fingerprint where users can check it independently of the key
servers: add it to `SECURITY.md` (and the project website, if any). Keep a
revocation certificate and a backup of the secret key offline. To rotate,
publish the new key the same way and update the secret and `SECURITY.md`
in the same change.

### 5. crates.io

1. Log in at <https://crates.io> with the GitHub account that should own the
   crates, and verify an e-mail address.
2. Under **Account Settings, API Tokens, New Token**, create a token with
   only the scopes `publish-new` and `publish-update`, limited to the crates
   `post-envelope` and `post-cli` (or the pattern `post-*` if the form
   refuses names that do not exist yet), with an expiry. crates.io shows it
   once. Store it as the organization secret `CARGO_REGISTRY_TOKEN`
   (ADR 0060), with repository access limited to post:
   `gh secret set CARGO_REGISTRY_TOKEN --org codeheadsystems --visibility selected --repos post`
   (it prompts for the value; it needs an organization admin). Before it
   expires, create a new one and replace the secret.
3. The crates belong to the account that published them. After the first
   publish, add a co-owner (`cargo owner --add github:codeheadsystems:TEAM`
   or another maintainer) so the crates do not depend on one account.
4. After the first publish, consider crates.io trusted publishing (OIDC) to
   replace the token (a change to ADR 0051 and ADR 0060).

### 6. The repository

The repository is `github.com/codeheadsystems/post`, and the Go module is
`github.com/codeheadsystems/post/go`. No tag was ever published under
`github.com/wolpert/post`.

## Each release

1. **Upstream checks.** Run every check in ["Upstream checks"](#upstream-checks)
   and update its "last checked" date. Handle or record any change first.
2. **Versions.** If the version changes, set it in
   `java/post/build.gradle.kts`, `rust/post-envelope/Cargo.toml`,
   `rust/post-cli/Cargo.toml` (its `version` and its `=` requirement on
   `post-envelope`), then `cargo update --workspace` in `rust` and
   `cargo update -p post-envelope` in `rust/fuzz`. A new specification
   version also means the registry's `spec_version` (with an ADR). The
   install lines name the version too: update `README.md` ("Install and
   use"), `go/README.md`, `rust/post-envelope/README.md`, `java/README.md`
   and `site/index.html` (`grep -rn 'X.Y.Z' --include=*.md --include=*.html .`
   with the old version finds them). For a new specification version, also
   update the suite table in `site/index.html` ("Suites in X.Y"), and read
   the whole page for claims that no longer hold, such as "every library reads
   every object", the named signature suites and the code examples. A change
   under `site/` is published as soon as it reaches `main`, so merge it only
   once the packages are available.
3. **Changelog.** Write the version's section in `CHANGELOG.md` and replace
   `Unreleased` with the date: `## X.Y.Z (YYYY-MM-DD)`, or the workflow
   refuses to publish. The release notes are that section, after the
   pre-1.0 notice the workflow adds.
4. **Check locally:**
   ```sh
   python3 tools/release/release.py check --ref refs/tags/vX.Y.Z --notes /tmp/notes.md
   (cd java && ./gradlew build :post:publishMavenPublicationToStagingRepository)
   (cd rust && cargo +1.96.0 publish --dry-run --locked -p post-envelope -p post-cli)
   ```
   (1.96.0 is the workflow's `RUST_TOOLCHAIN`.)
   Merge to `main` and wait for CI and the advisories check to pass.
5. **Rehearsal (required before the first release, and after any change to
   the release workflow):** push a test tag (`git tag vX.Y.Z-test.1 && git
   push origin vX.Y.Z-test.1`). It builds and attests everything and makes a
   draft pre-release; it never publishes. To check the Maven Central secrets
   too, run the workflow from that tag with
   `gh workflow run release.yml --ref vX.Y.Z-test.1 -f check-maven-credentials=true`
   and approve `release-maven`: the job imports the signing key, signs a test
   message and asks the Central Portal, read-only, whether the version is
   published, and checks that the public key is on the key servers. Check
   that every job passed, including "Rebuild matches the attested build",
   which rebuilds the jars and crates on a fresh runner, as the publish jobs
   will, and compares them byte for byte, and "Verify the attestations".
   (The pinned `JAVA_VERSION` in setup-java and the macOS Intel runner have
   not run before 0.2.0.) Check the draft as in step 7, then delete the
   draft and its tag, the release first:
   `gh release delete vX.Y.Z-test.1 --cleanup-tag --yes && git tag -d vX.Y.Z-test.1`.

   The rehearsal cannot exercise the uploads themselves: Central's
   validation of the bundle, `cargo publish`, and the creation of the
   `go/` tag. That is why step 8 approves Maven Central first.
6. **Tag** the release commit on `main`:
   `git tag -a vX.Y.Z -m "post X.Y.Z" && git push origin vX.Y.Z`.
7. **Check the draft.** When the build jobs finish, check that the job
   "Verify the attestations" passed. It runs `gh attestation verify` on
   every release file, as a user would: build provenance from
   `release.yml`, for this tag (`--source-ref`, so a rehearsal's
   attestations, which cover the same reproducible digests, do not count),
   and an SBOM attestation for the jar, the crates and the binaries. The
   publish jobs wait for it, so no approval is asked for until it passes.
   Then open the draft release, download a few files and check them:
   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   ```
   That job checks the workflow's work with the workflow's own copy of
   `gh`. For an independent check, run the same command on your machine
   with a current `gh` (Ubuntu's package has no `attestation` command; GitHub's
   own apt repository and its release binaries are current):
   ```sh
   gh attestation verify post-X.Y.Z.jar --repo codeheadsystems/post --source-ref refs/tags/vX.Y.Z
   gh attestation verify post-X.Y.Z.jar --repo codeheadsystems/post --source-ref refs/tags/vX.Y.Z --predicate-type https://cyclonedx.org/bom
   ```
8. **Approve.** Before approving, check that the run is the one you
   expect: its commit (shown on the run page) is the tag you pushed and is
   on `main`, and `git diff RUN_COMMIT main` shows nothing you do not
   expect. Look at the whole tree, not only `.github/workflows/`: the
   publish jobs run the tagged commit's workflow, scripts in
   `tools/release/` and the Gradle build with the signing key in reach
   (ADR 0054). Each publish job rebuilds and refuses to publish anything
   that is not byte for byte the attested build.

   Approve in this order, one at a time, because each publish is final:
   1. **`release-maven`** first, and wait for the job to end with
      `PUBLISHED` or `PUBLISHING`. If Central rejects the bundle, reject the
      other two deployments: nothing is published yet, so after the fix you
      can delete the draft release and the tag and tag the same version again
      on the fixed commit (`gh release delete vX.Y.Z --cleanup-tag --yes`).
   2. **`release-crates`**: `post-envelope`, then `post-cli`.
   3. **`release-go`** last: the `go/vX.Y.Z` tag can never move.

   Once any one of them has published, a fix needs a new patch version.
9. **Confirm** the packages: `com.codeheadsystems:post` on
   <https://central.sonatype.com> (it can take 30 minutes to reach Maven
   Central), `post-envelope` and `post-cli` on crates.io, and
   `go list -m MODULE@vX.Y.Z`.
10. **Publish the draft release** on GitHub.

## When a publish job fails

Fix the cause, then re-run only the failed job ("Re-run failed jobs"); it
asks for its environment's approval again. A version that reached Maven
Central or crates.io cannot be replaced: if what was published is wrong,
release a new patch version (and yank the crate if it is harmful).

- **Maven Central:** before any re-run, open the Portal's **Deployments**
  page (<https://central.sonatype.com/publishing/deployments>). If a
  deployment of `com.codeheadsystems:post:X.Y.Z` is there and is
  validating, publishing or published, do not re-run: wait for it, or
  publish or drop it there. The Portal rejects a second upload of the same
  version, so re-run only when the deployment failed and you have dropped
  it, or none exists (the upload itself failed). The job retries a failing
  status request up to 10 times in a row, then stops and tells you to check
  the Portal.
- **crates.io:** check which crates have version X.Y.Z
  (`https://crates.io/crates/post-envelope/X.Y.Z` and `.../post-cli/X.Y.Z`).
  The job asks crates.io first and publishes only the missing ones, so a
  re-run after `post-envelope` went out publishes `post-cli` alone. By hand,
  from the tagged commit:
  `cargo publish --locked --no-verify -p post-cli`.
- **Go:** a `go/vX.Y.Z` tag that already points at the run's commit is
  skipped, and the job only asks the proxy to fetch it; a tag on another
  commit fails the job, and must not be moved (the proxy and checksum
  database may already have it).
- **The draft release:** re-running the workflow from the tag with dry-run
  off replaces the draft's files; a published release is never changed.
  Runs of one tag share a concurrency group, so such a run waits until the
  first one ends: cancel the first run, or let it finish, first. The re-run
  asks for all three approvals again; reject those whose package is
  already published (approving `release-maven` again would try a second
  upload, which the Portal rejects).
