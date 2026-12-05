// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;

/**
 * Reads post objects (spec section 7.2). Immutable and thread-safe.
 *
 * <pre>{@code
 * Decryptor dec = Decryptor.builder(keys).policy(Policy.defaults()).build();
 * try (DecryptingInputStream in = dec.decrypt(Files.newInputStream(path))) {
 *     byte[] plaintext = in.readAllBytes(); // throws PostException on any failure
 * }
 * }</pre>
 */
public final class Decryptor {

    private final KeyProvider keyProvider;
    private final Policy policy;

    private Decryptor(Builder b) {
        this.keyProvider = b.keyProvider;
        this.policy = b.policy;
    }

    public static Builder builder(KeyProvider keyProvider) {
        return new Builder(keyProvider);
    }

    /**
     * Reads and authenticates the header and unwraps the DEK. Throws
     * PostException if the header is invalid, refused, unopenable or forged.
     */
    public DecryptingInputStream decrypt(InputStream source) throws IOException {
        Objects.requireNonNull(source, "source");
        try {
            return new DecryptingInputStream(source, ObjectReader.open(source, keyProvider, policy));
        } catch (Fail f) {
            throw f.toPublic();
        }
    }

    /** Decrypts a whole object held in memory. */
    public byte[] decrypt(byte[] object) throws IOException {
        try (DecryptingInputStream in = decrypt(new ByteArrayInputStream(object))) {
            return in.readAllBytes();
        }
    }

    /** Builds a {@link Decryptor}. */
    public static final class Builder {
        private final KeyProvider keyProvider;
        private Policy policy = Policy.defaults();

        private Builder(KeyProvider keyProvider) {
            this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        }

        public Builder policy(Policy policy) {
            this.policy = Objects.requireNonNull(policy, "policy");
            return this;
        }

        public Decryptor build() {
            return new Decryptor(this);
        }
    }
}
