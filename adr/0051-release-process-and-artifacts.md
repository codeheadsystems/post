<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0051. Release 0.x from a tag, attest every artifact, and publish only after approval

- **Status:** Accepted (publishing, signing and SBOMs decided by the
  maintainer, 2026-12-09 and 2026-12-10; the `post` distribution is
  recommended here, for the maintainer to confirm at the first go-ahead;
  the Maven Central secrets and PGP signing are superseded by ADR 0054,
  and the crates.io token's place by ADR 0060)
- **Date:** 2026-12-10
- **Related:** ADR 0021, ADR 0022, ADR 0033, ADR 0034, ADR 0037, ADR 0038,
  ADR 0042, ADR 0044, ADR 0052; `reports/phase4-plan.md` item 5;
  `RELEASING.md`; `.github/workflows/release.yml`

## Context

ADR 0044 keeps post at 0.x but allows 0.x releases. The maintainer decided on
2026-12-09 and 2026-12-10 that:

- 0.x releases are published: Java to Maven Central, Rust to crates.io, and a
  tag for the Go module, each only after the maintainer's go-ahead;
- GitHub release artifacts carry Sigstore-based GitHub artifact attestations
  (build provenance), and every package gets an attested CycloneDX SBOM;
- the Maven Central publication is also PGP-signed, as Central requires;
- the project will move to `github.com/codeheadsystems/post`, and the Go
  module path changes with the move, not before.

Nothing had been released or tagged. The Java library was `0.1.0-SNAPSHOT`,
`post-envelope` 0.1.0 and `post-cli` 0.0.0 (unpublished, ADR 0042); the
specification and the registry are at 0.2 and 0.2.0.

## Decision

### Versions and tags

- The first release is **0.2.0**: specification 0.2, registry 0.2.0, and
  every library at 0.2.0. While post is at 0.x, a library's `MAJOR.MINOR` is
  the specification version it implements, and `PATCH` counts releases that
  leave the specification alone. Java, Rust (`post-envelope` and `post-cli`)
  and Go are released together, with one version. `post-cli` requires
  `post-envelope` with `=`, at the same version.
- Each library already reports the specification it implements:
  `RegistryInfo.SPEC_VERSION` (Java), `post_envelope::SPEC_VERSION` (Rust),
  `post.SpecVersion` (Go) and `post --version`.
- **`vX.Y.Z`** tags a repository release and starts the release workflow.
  **`go/vX.Y.Z`** is the Go module's tag (the module lives in `/go`); the
  workflow creates it on the same commit when the maintainer approves the
  publish. Nobody pushes `go/` tags by hand.
- A tag with a suffix (**`vX.Y.Z-test.1`**, any `-` suffix) is a test tag:
  the workflow builds, tests, attests and makes a draft pre-release, and never
  publishes. A manual run (`workflow_dispatch`) is a dry run unless it is
  started from a `vX.Y.Z` tag with the dry run turned off, which is how a
  release is retried.

### What each ecosystem gets

| Ecosystem | Published | How |
| --- | --- | --- |
| Maven Central | `com.codeheadsystems:post`: jar, sources jar, javadoc jar, POM, Gradle module metadata, each with a PGP signature | Core Gradle `maven-publish` and `signing` plugins write a local staging repository; the workflow uploads it as a bundle through the Central Portal Publisher API with `curl`. No third-party plugin. |
| crates.io | `post-envelope` (library) and `post-cli` (the `post` command) | `cargo publish --locked` |
| Go | the `go/vX.Y.Z` tag | the module proxy fetches it from the repository |
| GitHub release | the jars and POM, the `.crate` files, the `post` binaries, one CycloneDX SBOM per package, `SHA256SUMS` and the notes | a draft release that the maintainer publishes |

- The POM names the project, describes it as pre-1.0, gives the MIT license,
  "The post authors" as developers, the repository as URL and SCM, and
  depends on `org.bouncycastle:bcprov-jdk18on:1.87`, the version ADR 0022
  pins. Every jar carries `META-INF/LICENSE`.
- `post-interop` and `post-registry-gen` stay `publish = false`.
- **`post` goes to crates.io and ships as binaries**, built with default
  features (so they cannot write the format 1 preview, ADR 0042) for
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (static, so
  they run on any Linux distribution) and `aarch64-apple-darwin` and
  `x86_64-apple-darwin`. The Linux builds run on native x86_64 and Arm
  runners and the macOS builds on one macOS runner, so nothing needs a
  cross-compiling toolchain. Windows is not built: the runner's stale-lock
  detection is Linux-only and `post` is not tested on Windows.
  `tools/check-licenses.py` now holds `post-cli`'s tree, which ships in the
  binaries, to the same license rule as `post-envelope`'s (ADR 0037).

### Signing and SBOMs

- Every file attached to the GitHub release except `SHA256SUMS` has a
  **build provenance attestation** (`actions/attest`, Sigstore, signed with
  the workflow's OIDC identity), made in the job that built it. Each
  package's **CycloneDX SBOM** (ADR 0052) is attested for that package's main
  artifact: the jar, each `.crate` (both by the digest their build job
  recorded), and each `post` archive (with `post-cli`'s SBOM). The SBOMs are
  written in jobs that cannot attest, and attested by a job that runs no
  third-party tool. The Go module has no file of its own, so its SBOM gets a
  provenance attestation, and the Go checksum database covers the module.
  `actions/attest` does both kinds; `actions/attest-sbom` is deprecated in
  its favour, and `actions/attest-build-provenance` is now a wrapper of it.
- **PGP** signs the Maven Central publication only, with the key held in the
  `release-maven` environment's secrets. Release files on GitHub are not
  PGP-signed; the attestations cover them.
- crates.io has no signatures; the `.crate` files on the GitHub release are
  attested, and the publish job checks that what it uploads is byte for byte
  what was attested (below).

### The go-ahead gate

- Each job that publishes runs in its own GitHub environment, which the
  maintainer configures with required reviewers: **`release-maven`** (Maven
  Central), **`release-crates`** (crates.io) and **`release-go`** (the Go
  tag). GitHub asks for approval per environment, so each can be approved or
  rejected on its own. Each environment holds only its own secrets. The jobs
  run only for a `vX.Y.Z` tag that is not a dry run and whose `CHANGELOG.md`
  heading has a date (`## X.Y.Z (YYYY-MM-DD)`).
- The controls on what gets released are a tag ruleset that lets only
  maintainers create, move or delete `v*` and `go/v*` tags, and the
  approver, who compares the run's commit and its
  `.github/workflows/release.yml` with `main` before approving. The
  workflow's own check that the commit is on `main` is a sanity check only:
  it runs from the tagged commit's copy of the workflow.
- Nothing is built before the full CI workflow and the RustSec advisory check
  pass on the tagged commit: the release workflow calls both.
- The jobs that build and attest never see a publishing secret. The publish
  jobs rebuild (the signing key is only there), and refuse to publish unless
  the rebuilt jars, POM, module metadata and `.crate` files are byte for byte
  the attested ones. The Java archives are reproducible for this (fixed
  timestamps and file order, javadoc without a timestamp).
- The workflow leaves the GitHub release as a draft. The maintainer checks
  the published packages and the attestations, then publishes it.

### Release notes

The release notes start with a notice that post is pre-1.0, that the format
may change and objects may need an upgrade, and that it must not protect
real data (ADR 0044). Then come the `CHANGELOG.md` section for the version,
the packages, and how to verify the attestations with `gh attestation
verify`.

### The repository URL

The repository URL is written in as few places as possible: the workspace
`repository` in `rust/Cargo.toml`, `repositoryUrl` in
`java/post/build.gradle.kts`, the Go module path (`go/go.mod` and the
module's own imports), and links in the READMEs. The workflow uses
`github.repository`. `RELEASING.md` lists the places to change at the move.

## Consequences

- One tag releases everything, after three approvals, one per environment.
  A failure in one publish job leaves the others published; RELEASING.md
  gives the recovery for each. The crates.io job skips a crate whose version
  is already there, and the Go job skips a tag that already points at the
  commit.
- Maven Central and crates.io never forget a version. A bad release is fixed
  by a new patch release (and a crates.io yank), not by replacing files.
- The Go module path changes at the move. A `go/v0.2.0` tag published before
  the move stays under `github.com/wolpert/post/go` for good (the proxy keeps
  it), and later releases start a new module path. If the move comes soon,
  the maintainer can reject the `release-go` deployment of 0.2.0 and publish the Go
  module first under the new path.
- The three environments, their secrets, the Central Portal namespace and
  the PGP key are set up once by the maintainer (`RELEASING.md`). Until
  then, tag builds and dry runs work and every publish job fails at its
  first step with a message naming the missing secret.
- Attestations on a private repository need a paid GitHub plan, and Arm
  Linux runners are free only for public repositories. post is public.
- The first crates.io publish needs an API token. Once both crates exist,
  crates.io trusted publishing (OIDC) could replace the token; that is a
  later change to this ADR.

## Alternatives considered

- **A third-party Gradle plugin for Maven Central** (for example
  `com.vanniktech.maven.publish` or JReleaser): convenient, but a new build
  dependency with its own tree and keys (ADR 0038), to replace one `curl`
  upload and a status poll.
- **Signing the release files with PGP too:** a second key to manage and a
  weaker check than Sigstore attestations, which bind each file to this
  repository, the workflow and the commit.
- **Letting the build job sign the Maven publication:** simpler, but it puts
  the signing key in a job that runs before the go-ahead, on every tag.
- **`post` only from crates.io, or only as binaries:** `cargo install` needs a
  Rust toolchain, and binaries alone leave Rust users without the usual
  install path. Both cost little.
- **glibc Linux binaries:** they would need the runner's glibc (2.39) or
  newer, which rules out older distributions. musl builds are static, and
  post is pure Rust.
- **Separate version numbers per library:** they would let a Go-only fix
  skip the other libraries, but readers would have to map library versions
  to specification versions. Releases are rare; one version is simpler.

## Amendment (2026-12-10, after the internal review)

The first version put all three publish jobs in one `release` environment.
GitHub approves per environment, so the Go job could not be rejected on its
own. They now use `release-maven`, `release-crates` and `release-go`. The
review also led to: the tag ruleset and the approver's comparison with
`main` as the controls (the in-workflow check is a sanity check);
`cargo publish --no-verify`, so nothing compiles while the crates.io token
is in the environment (`cargo package` has built the crates already); SBOM
tools moved out of the jobs that can attest (ADR 0052); and a dated
`CHANGELOG.md` heading checked by `tools/release/release.py`.
