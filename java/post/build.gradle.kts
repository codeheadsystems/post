// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

plugins {
    `java-library`
}

group = "com.codeheadsystems"
version = "0.1.0-SNAPSHOT"

java {
    // Baseline: Java 21 (ADR 0021). Compile and test on a JDK 21 toolchain so
    // that nothing newer than 21 leaks into the library.
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

dependencies {
    // The only runtime dependency (ADR 0022).
    api(libs.bcprov)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 21
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
}
