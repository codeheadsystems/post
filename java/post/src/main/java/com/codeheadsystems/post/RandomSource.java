// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import java.util.function.Supplier;

/**
 * Where the library gets its randomness (ADR 0023). Production code uses
 * {@link SystemRandomSource}. Only test code, in this package, can supply a
 * deterministic implementation; the public API has no way to select one.
 */
interface RandomSource {

    /** Fills {@code out} with random bytes (object IDs and DEKs). */
    void nextBytes(byte[] out);

    /** A SecureRandom view, for hedged ML-DSA signing. */
    SecureRandom secureRandom();

    /**
     * Runs one HPKE encapsulation. Production runs it as is, so the provider
     * draws the encapsulation randomness from its own source. Test builds pin
     * the provider's source around this call.
     */
    <T> T encapsulate(WrapSuite suite, Supplier<T> encapsulation);
}
