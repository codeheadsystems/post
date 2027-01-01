// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;

/**
 * A recipient private key held locally: the KEM seed (32 bytes for the
 * hybrids, 64 bytes for ML-KEM; ADR 0013). Destroy it when done.
 */
public final class RecipientPrivateKey implements Destroyable {

    private final WrapSuite suite;
    private final byte[] seed;
    private final RecipientPublicKey publicKey;
    private volatile boolean destroyed;

    /** Takes ownership of {@code seed}, and erases it if the seed is not valid. */
    RecipientPrivateKey(WrapSuite suite, byte[] seed, byte[] pskIdentifier) {
        this.suite = suite;
        this.seed = seed;
        try {
            AsymmetricCipherKeyPair kp = HpkeOps.keyPair(suite, seed);
            byte[] pk = HpkeOps.serializePublicKey(suite, kp);
            this.publicKey = suite.usesPsk()
                    ? RecipientPublicKey.ofPsk(suite, pk, pskIdentifier)
                    : RecipientPublicKey.of(suite, pk);
        } catch (RuntimeException e) {
            Bytes.zero(seed);
            throw e;
        }
    }

    /** Recreates a base-mode private key from its seed. */
    public static RecipientPrivateKey fromSeed(WrapSuite suite, byte[] seed) {
        if (suite.usesPsk()) {
            throw new IllegalArgumentException(suite.registryName() + " needs a PSK identifier");
        }
        return new RecipientPrivateKey(suite, seed.clone(), new byte[0]);
    }

    /** Recreates a PSK-suite private key from its seed and PSK identifier. */
    public static RecipientPrivateKey fromSeed(WrapSuite suite, byte[] seed, byte[] pskIdentifier) {
        if (!suite.usesPsk()) {
            throw new IllegalArgumentException(suite.registryName() + " does not use a PSK");
        }
        RecipientPublicKey.checkPskIdentifier(pskIdentifier);
        return new RecipientPrivateKey(suite, seed.clone(), pskIdentifier);
    }

    /**
     * Reads a private JWK (spec sections 8.4 and 8.5) of a wrap suite: the
     * seed must give the JWK's public key and key ID. Every failure is a
     * {@link PostFormatException} that does not say which check failed. The
     * caller should erase {@code json} afterwards.
     */
    public static RecipientPrivateKey fromJwk(byte[] json) throws PostFormatException {
        return Jwk.read(json, RecipientPrivateKey.class, Jwk.Expect.PRIVATE);
    }

    /** Generates a new base-mode key pair from the platform CSPRNG. */
    public static RecipientPrivateKey generate(WrapSuite suite) {
        byte[] seed = new byte[suite.privateKeyLength()];
        new SecureRandom().nextBytes(seed);
        try {
            return fromSeed(suite, seed);
        } finally {
            Bytes.zero(seed);
        }
    }

    /** Generates a new PSK-suite key pair from the platform CSPRNG. */
    public static RecipientPrivateKey generate(WrapSuite suite, byte[] pskIdentifier) {
        byte[] seed = new byte[suite.privateKeyLength()];
        new SecureRandom().nextBytes(seed);
        try {
            return fromSeed(suite, seed, pskIdentifier);
        } finally {
            Bytes.zero(seed);
        }
    }

    public WrapSuite suite() {
        return suite;
    }

    public RecipientPublicKey publicKey() {
        return publicKey;
    }

    public KeyId keyId() {
        return publicKey.keyId();
    }

    /** A copy of the seed, for storage. The caller must protect and erase it. */
    public byte[] seed() {
        checkNotDestroyed();
        return seed.clone();
    }

    /** A freshly expanded key pair, for one use: {@link HpkeOps#open} erases it. */
    AsymmetricCipherKeyPair keyPair() {
        checkNotDestroyed();
        return HpkeOps.keyPair(suite, seed);
    }

    private void checkNotDestroyed() {
        if (destroyed) {
            throw new IllegalStateException("key destroyed");
        }
    }

    @Override
    public void destroy() {
        Bytes.zero(seed);
        destroyed = true;
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }

    @Override
    public String toString() {
        return "RecipientPrivateKey[" + suite.registryName() + ", " + keyId().toHex() + "]";
    }
}
