// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

// Conventions shared by every Java project in this build (ADR 0021).
subprojects {
    plugins.withType<JavaPlugin> {
        extensions.configure<JavaPluginExtension> {
            // Compile and test on a JDK 21 toolchain so nothing newer leaks in.
            toolchain {
                languageVersion = JavaLanguageVersion.of(21)
            }
        }
        tasks.withType<JavaCompile>().configureEach {
            options.release = 21
            options.encoding = "UTF-8"
            options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
        }
    }
}
