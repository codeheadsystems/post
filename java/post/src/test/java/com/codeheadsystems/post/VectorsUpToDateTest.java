// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Phase 1 gate: regenerating the vectors with the test-only randomness source
 * gives byte-identical files (ADR 0023).
 */
class VectorsUpToDateTest {

    @Test
    void regeneratedVectorsAreByteIdentical() throws IOException {
        Path dir = Path.of(System.getProperty("post.vectors.dir", "../../vectors"));
        Path seeds = Path.of(System.getProperty("post.fuzz.seeds.dir", "src/fuzz/seeds"));
        VectorGenerator generator = new VectorGenerator();
        Map<String, String> files = generator.generate();
        for (Map.Entry<String, String> f : files.entrySet()) {
            assertArrayEquals(Files.readAllBytes(dir.resolve(f.getKey())), f.getValue().getBytes(StandardCharsets.UTF_8),
                    f.getKey() + " differs from a fresh generation; run ./gradlew :post:generateVectors");
        }
        for (Map.Entry<String, byte[]> s : generator.fuzzSeeds().entrySet()) {
            assertArrayEquals(Files.readAllBytes(seeds.resolve(s.getKey() + ".bin")), s.getValue(), s.getKey());
        }
        try (Stream<Path> existing = Files.list(seeds)) {
            assertEquals(generator.fuzzSeeds().size(), existing.filter(p -> p.toString().endsWith(".bin")).count());
        }
        Path jwkSeeds = Path.of(System.getProperty("post.fuzz.jwk.seeds.dir", "src/fuzz/jwk-seeds"));
        for (Map.Entry<String, byte[]> s : generator.jwkFuzzSeeds().entrySet()) {
            assertArrayEquals(Files.readAllBytes(jwkSeeds.resolve(s.getKey() + ".bin")), s.getValue(), s.getKey());
        }
        try (Stream<Path> existing = Files.list(jwkSeeds)) {
            assertEquals(generator.jwkFuzzSeeds().size(),
                    existing.filter(p -> p.toString().endsWith(".bin")).count());
        }
    }
}
