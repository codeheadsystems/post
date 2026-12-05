// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

rootProject.name = "post-java"

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}

// minijson: strict JSON for build tooling and tests (never a library dependency).
// registry-codegen: generates the registry constants from ../registry (ADR 0019).
// post: the library.
include("minijson", "registry-codegen", "post")
