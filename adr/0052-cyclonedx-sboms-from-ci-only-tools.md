<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0052. Write CycloneDX SBOMs with each ecosystem's CycloneDX tool, run only in the release workflow

- **Status:** Accepted
- **Date:** 2026-12-10
- **Related:** ADR 0022, ADR 0033, ADR 0034, ADR 0037, ADR 0038, ADR 0046,
  ADR 0051

## Context

The maintainer decided that every package gets a CycloneDX SBOM, attested
with the release (ADR 0051). The CycloneDX project maintains a generator for
each of our ecosystems. Anything added to the Gradle build is a dependency
that must pass signature verification (ADR 0038); tools that run only in CI
are not dependencies of any library (as with cargo-audit, ADR 0046).

Checked on 2026-12-10:

- **CycloneDX Gradle plugin** 3.6.1 (`org.cyclonedx.bom`): published on the
  Gradle Plugin Portal only. Its jar has no PGP signature (the portal sends
  `.asc` requests to Maven Central, which does not have the artifact), so
  Gradle could pin it by checksum on first use, never by a publisher key.
  It also puts `maven-core` 3.10 and `cyclonedx-core-java` (Jackson, Apache
  Commons, a JSON schema validator and more) on the build classpath: a
  dozen new publishers whose keys we would have to check.
- **CycloneDX Maven plugin** 2.9.3 (`org.cyclonedx:cyclonedx-maven-plugin`,
  Apache-2.0) builds an SBOM from a POM. Run on the POM that Gradle
  publishes, it describes exactly what Maven Central users resolve.
- **cargo-cyclonedx** 0.5.10 (Apache-2.0) describes one crate's normal and
  build dependencies from `cargo metadata`.
- **cyclonedx-gomod** v1.12.0 (Apache-2.0) describes a Go module. It takes
  the module version from a plain `vX.Y.Z` git tag and cannot see `go/vX.Y.Z`.

## Decision

- Each package gets one **CycloneDX 1.6 JSON** SBOM, written in the release
  workflow by the ecosystem's CycloneDX tool, pinned to an exact version and
  installed there, outside every build:
  - **Java:** `cyclonedx-maven-plugin` 2.9.3, run by Apache Maven 3.9.16 on
    the POM the Gradle publication writes (`makeBom`, without test and
    provided scope, with `--strict-checksums`). Maven and the plugin come
    through Google's Maven Central mirror (`POST_MAVEN_MIRROR`, as in CI),
    and Maven is checked against a SHA-512 pinned in the workflow. When
    it was pinned, that archive's `.asc` verified with Slawomir Jaranowski's
    key `84789D24DF77A32433CE1F079EB80E92EB2135B1` from the Apache Maven
    `KEYS` file on downloads.apache.org, and the digest matched the one
    Apache publishes.
  - **Rust:** `cargo-cyclonedx` 0.5.10 (`cargo install --locked`), once for
    `post-envelope` and once for `post-cli`, for all targets. The `post`
    binaries are attested with `post-cli`'s SBOM.
  - **Go:** `cyclonedx-gomod` v1.12.0 (`go install`, checked by the Go
    checksum database), as a library with the standard library listed.
    `tools/release/release.py` then records the release version and the MIT
    license of the module, which the tool cannot read from a `go/` tag.
- No SBOM tool is added to the Gradle build, the Cargo workspace or the Go
  module, so nothing changes in dependency verification, the lockfiles or
  the license check, and no new key is trusted.
- Before attesting, `tools/release/release.py check-sbom` checks each SBOM:
  it describes the right package and version; the Java SBOM lists Bouncy
  Castle and nothing else; each Rust SBOM lists `hpke` and the RustCrypto
  crates and no unpublished workspace crate; the Go SBOM lists nothing but
  the standard library.
- The SBOMs carry the license of every component, which is where ADR 0037
  asked release license lists to be recorded.

## Consequences

- The SBOM tools run in their own jobs, with read-only repository access
  and no permission to attest (no `id-token`), after the artifacts are built
  and attested. Their only output is the SBOM, which `release.py` checks
  again in the job that attests it; that job runs no third-party tool and
  attests the jar and crates by the digests their build jobs recorded. A
  compromised tool could still write a wrong SBOM that passes the checks.
  They never run where the publishing secrets are.
- A tool upgrade is a manual change to the workflow, reviewed like a
  dependency bump. Dependabot does not see these pins.
- SBOM timestamps and serial numbers differ between runs; the SBOMs are not
  reproducible, and the publish jobs do not compare them.

## Alternatives considered

- **The CycloneDX Gradle plugin in the build:** the most direct, but
  unsigned on the Plugin Portal and a large new trusted tree (above). We
  would revisit it if it were published, signed, on Maven Central.
- **A generic scanner (Syft, Trivy, cdxgen):** one tool for all three, but
  it infers dependencies from files rather than from each build tool's own
  resolution, and brings its own large dependency tree.
- **Writing the SBOMs ourselves:** the Java and Go ones would be short, but
  the request was for each ecosystem's own tool, and a hand-written SBOM is
  one more format writer to maintain.
- **SPDX instead of CycloneDX:** the maintainer chose CycloneDX.

## Amendment (2026-12-10, after the internal review)

The first version ran the SBOM tools in the build jobs, which can attest, and
fetched Maven from Maven Central directly. The tools now run in jobs
without attestation rights, a separate job attests their output, and Maven
and the plugin come through the Maven Central mirror CI already uses.
