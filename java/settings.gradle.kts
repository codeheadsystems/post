// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

rootProject.name = "post-java"

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // CI sets POST_MAVEN_MIRROR to a Maven Central mirror: Maven Central
        // rate-limits shared CI addresses (HTTP 429). Gradle asks the mirror
        // first and Maven Central only for what the mirror does not have.
        // Dependency verification (signatures and checksums, ADR 0038) checks
        // every artifact, whichever repository serves it.
        val mirror = providers.environmentVariable("POST_MAVEN_MIRROR").orNull
        if (!mirror.isNullOrBlank()) {
            maven(mirror) { name = "MavenCentralMirror" }
        }
        mavenCentral()
    }
}

// minijson: strict JSON for build tooling and tests (never a library dependency).
// registry-codegen: generates the registry constants from ../registry (ADR 0019).
// post: the library.
include("minijson", "registry-codegen", "post")
