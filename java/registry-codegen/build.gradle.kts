// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// The Java registry generator. Its source lives with the registry
// (registry/generators/java) so that every language's generator sits together.
plugins {
    java
}

sourceSets {
    main {
        java.setSrcDirs(listOf("../../registry/generators/java/src"))
    }
}

dependencies {
    implementation(project(":minijson"))
}
