// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

import java.util.zip.ZipFile

plugins {
    `java-library`
}

group = "com.codeheadsystems"
version = "0.1.0-SNAPSHOT"

val registryFile = rootProject.layout.projectDirectory.file("../registry/post-registry.json")
val vectorsDir = rootProject.layout.projectDirectory.dir("../vectors")
val generatedRegistry = layout.buildDirectory.dir("generated/sources/registry/java/main")

val codegen: Configuration = configurations.create("codegen") {
    isCanBeConsumed = false
}

// The fuzz source set holds Jazzer targets; it is never published.
val fuzz: SourceSet = sourceSets.create("fuzz") {
    compileClasspath += sourceSets.main.get().output
    runtimeClasspath += sourceSets.main.get().output
}

dependencies {
    // The only runtime dependency (ADR 0022).
    api(libs.bcprov)

    codegen(project(":registry-codegen"))

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(project(":minijson"))
    testRuntimeOnly(libs.junit.platform.launcher)

    "fuzzImplementation"(libs.bcprov)
    "fuzzImplementation"(libs.jazzer.api)
    "fuzzRuntimeOnly"(libs.jazzer)
}

// Registry constants are generated from ../registry, never typed by hand (ADR 0019).
val generateRegistry = tasks.register<JavaExec>("generateRegistry") {
    description = "Generates the Java registry constants from registry/post-registry.json."
    classpath = codegen
    mainClass = "com.codeheadsystems.post.codegen.GenerateRegistry"
    val input = registryFile
    val output = generatedRegistry
    inputs.file(input)
    outputs.dir(output)
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(input.asFile.absolutePath, output.get().asFile.absolutePath)
    })
}

sourceSets.main {
    java.srcDir(generateRegistry)
}

tasks.jar {
    manifest {
        attributes(
            "Implementation-Title" to "post",
            "Implementation-Version" to project.version,
        )
        // Sealing stops another jar from adding classes to the package, so
        // nothing outside this jar can reach the package-private test hooks.
        attributes(mapOf("Sealed" to "true"), "com/codeheadsystems/post/")
    }
}

// ADR 0023: the published jar must not contain the deterministic test randomness.
val verifyJarHasNoTestRandomness = tasks.register("verifyJarHasNoTestRandomness") {
    description = "Fails if the library jar contains test-only randomness classes."
    val jarFile = tasks.jar.flatMap { it.archiveFile }
    inputs.file(jarFile)
    doLast {
        val names = ZipFile(jarFile.get().asFile).use { zip ->
            zip.entries().asSequence().map { it.name }.toList()
        }
        val forbidden = names.filter { it.contains("Test") || it.contains("Deterministic") || it.contains("Scripted") }
        check(forbidden.isEmpty()) { "test-only classes in the library jar: $forbidden" }
    }
}

tasks.check {
    dependsOn(verifyJarHasNoTestRandomness)
}

tasks.test {
    useJUnitPlatform()
    val vectors = vectorsDir
    val registry = registryFile
    systemProperty("post.vectors.dir", vectors.asFile.absolutePath)
    systemProperty("post.registry.file", registry.asFile.absolutePath)
    val fuzzSeeds = layout.projectDirectory.dir("src/fuzz/seeds")
    systemProperty("post.fuzz.seeds.dir", fuzzSeeds.asFile.absolutePath)
    val jwkFuzzSeeds = layout.projectDirectory.dir("src/fuzz/jwk-seeds")
    systemProperty("post.fuzz.jwk.seeds.dir", jwkFuzzSeeds.asFile.absolutePath)
    val providerVectors = rootProject.layout.projectDirectory.dir("../tools/provider-vectors/data")
    systemProperty("post.provider.vectors.dir", providerVectors.asFile.absolutePath)
    inputs.dir(vectors)
    inputs.dir(providerVectors)
    inputs.file(registry)
    maxHeapSize = "1g"
}

// Writes the shared vectors to ../vectors, the fuzz seed headers to
// src/fuzz/seeds and the JWK fuzz seeds to src/fuzz/jwk-seeds, with the
// test-only randomness source (ADR 0023).
// Regenerating must give byte-identical files.
tasks.register<JavaExec>("generateVectors") {
    description = "Regenerates the JSON vectors in ../vectors."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "com.codeheadsystems.post.VectorGenerator"
    val vectors = vectorsDir
    val seeds = layout.projectDirectory.dir("src/fuzz/seeds")
    val jwkSeeds = layout.projectDirectory.dir("src/fuzz/jwk-seeds")
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(vectors.asFile.absolutePath, seeds.asFile.absolutePath, jwkSeeds.asFile.absolutePath)
    })
}

// Runs a Jazzer fuzz target. Examples:
//   ./gradlew :post:fuzz -PfuzzSeconds=600                              (header parser)
//   ./gradlew :post:fuzz -PfuzzTarget=BodyFuzzTarget -PfuzzSeconds=180  (body reader)
//   ./gradlew :post:fuzz -PfuzzTarget=JwkFuzzTarget -PfuzzSeconds=120   (JWK reader)
val fuzzRun = tasks.register<JavaExec>("fuzzRun") {
    description = "Fuzzes with Jazzer (-PfuzzTarget, default HeaderParserFuzzTarget; -PfuzzSeconds, default 60)."
    classpath = fuzz.runtimeClasspath
    mainClass = "com.code_intelligence.jazzer.Jazzer"
    // The heap limit bounds the target's memory: running out of it is an
    // OutOfMemoryError, which Jazzer reports as a finding. libFuzzer's own RSS
    // check is off (-rss_limit_mb=0): on Linux a forked process starts with its
    // parent's peak RSS, so under a long-running Gradle daemon (2.4 GB, say) it
    // killed the fuzzer at start-up although the target used about 1 GB.
    maxHeapSize = "1g"
    val seconds = providers.gradleProperty("fuzzSeconds").orElse("60")
    val target = providers.gradleProperty("fuzzTarget").orElse("HeaderParserFuzzTarget")
    val fuzzDir = layout.buildDirectory.dir("fuzz")
    val seeds = layout.projectDirectory.dir("src/fuzz/seeds")
    val jwkSeeds = layout.projectDirectory.dir("src/fuzz/jwk-seeds")
    doFirst {
        fuzzDir.get().dir("corpus-" + target.get()).asFile.mkdirs()
    }
    argumentProviders.add(CommandLineArgumentProvider {
        val args = mutableListOf(
            "--target_class=com.codeheadsystems.post." + target.get(),
            "--reproducer_path=" + fuzzDir.get().asFile.absolutePath,
            "-artifact_prefix=" + fuzzDir.get().asFile.absolutePath + "/",
            "-max_total_time=" + seconds.get(),
            "-rss_limit_mb=0",
            fuzzDir.get().dir("corpus-" + target.get()).asFile.absolutePath,
        )
        if (target.get() == "HeaderParserFuzzTarget") {
            args.add(seeds.asFile.absolutePath)
        }
        if (target.get() == "JwkFuzzTarget") {
            args.add(jwkSeeds.asFile.absolutePath)
        }
        args
    })
}
tasks.register("fuzz") {
    description = "Alias for the Jazzer fuzz run."
    dependsOn(fuzzRun)
}

// Writes the test runtime classpath to build/interop/classpath.txt, so the
// cross-language interop driver (tools/interop/run.py) can start
// InteropTool with a plain `java -cp` for each step instead of a Gradle run.
tasks.register("writeInteropClasspath") {
    description = "Writes the classpath for the interop tool to build/interop/classpath.txt."
    dependsOn(tasks.named("testClasses"))
    val runtime = sourceSets.test.get().runtimeClasspath
    val target = layout.buildDirectory.file("interop/classpath.txt")
    inputs.files(runtime)
    outputs.file(target)
    doLast {
        val file = target.get().asFile
        file.parentFile.mkdirs()
        file.writeText(runtime.files.joinToString(File.pathSeparator) { it.absolutePath } + "\n")
    }
}
