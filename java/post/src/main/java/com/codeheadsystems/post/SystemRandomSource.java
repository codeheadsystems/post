// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import java.util.function.Supplier;

/**
 * The production randomness source: the platform CSPRNG for object IDs, DEKs
 * and signature randomness. HPKE encapsulation randomness is drawn by Bouncy
 * Castle from {@code CryptoServicesRegistrar.getSecureRandom()}, a JVM-wide
 * setting: applications must not install a non-cryptographic or
 * deterministic source there (spec section 14).
 */
final class SystemRandomSource implements RandomSource {

    static final SystemRandomSource INSTANCE = new SystemRandomSource();

    private final SecureRandom random = new SecureRandom();

    private SystemRandomSource() {
    }

    @Override
    public void nextBytes(byte[] out) {
        random.nextBytes(out);
    }

    @Override
    public SecureRandom secureRandom() {
        return random;
    }

    @Override
    public <T> T encapsulate(WrapSuite suite, Supplier<T> encapsulation) {
        return encapsulation.get();
    }
}
