<!--
SPDX-FileCopyrightText: 2026 The post authors
SPDX-License-Identifier: MIT
-->

# 0021. Build the Java library with Gradle for a Java 21 baseline

- **Status:** Accepted
- **Date:** 2026-12-05
- **Related:** ADR 0022, CLAUDE.md

## Context

The Java library is the reference implementation. Its build must be
reproducible, pin every dependency, and leave room for the registry generator,
the vector generator and a Jazzer fuzz target in Phase 1.

## Decision

- **Java 21 baseline.** The library compiles with `--release 21` on a JDK 21
  toolchain and is tested on 21; CI also tests on JDK 25. Java 21 is an LTS
  release with records, sealed types and pattern matching, and nothing newer
  is needed: the post-quantum primitives come from Bouncy Castle, because the
  JDK has no post-quantum HPKE (JDK 26's HPKE is classical only). Using one
  provider for everything also keeps the bc-fips path (ADR 0014) simple.
  JDK 24's ML-KEM/ML-DSA and JDK 25's KDF API are deliberately not used.
- **Gradle** 9.9.3 through the wrapper, with the distribution's SHA-256 pinned
  in `gradle-wrapper.properties`; Kotlin DSL; a version catalog
  (`gradle/libs.versions.toml`) with exact versions; **dependency
  verification** with SHA-256 checksums (`gradle/verification-metadata.xml`).
  Toolchains are detected locally and never downloaded silently.
- The Gradle root is `/java`, so the monorepo stays language-neutral; tasks
  reach `../registry` and `../vectors` by relative path.
- Compiler flags: `-Xlint:all -Werror`.
- **Libraries:** Bouncy Castle `bcprov-jdk18on` 1.87 is the only runtime
  dependency (ADR 0022). Test scope: JUnit 6.1.3; Jazzer 0.30.0 for fuzzing
  (Phase 1 confirms it runs with JUnit 6; if not, the fuzz target uses
  Jazzer's standalone driver); a JSON library in test scope only, for reading
  vectors.
- Coordinates: group `com.codeheadsystems`, packages under
  `com.codeheadsystems.post`.

## Consequences

- `cd java && ./gradlew build` is the single command for compile, test and
  dependency verification (see CLAUDE.md).
- Changing any dependency version needs a checksum refresh, which shows up in
  review.

## Alternatives considered

- **Maven** works, but Gradle has toolchains, version catalogs and dependency
  verification built in, and matches the maintainer's other projects.
- **A Java 25 baseline** would allow the JDK KDF API, but post does not need it
  and 21 reaches more deployments.
