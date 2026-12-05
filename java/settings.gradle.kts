// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

rootProject.name = "post-java"

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}

include("post")
