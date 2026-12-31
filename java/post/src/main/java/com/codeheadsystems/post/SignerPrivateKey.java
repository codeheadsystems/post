// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

/** A signer's private key: its seed (spec section 8.1). Destroy it when done. */
public final class SignerPrivateKey implements Destroyable {

    private final SignatureSuite suite;
    private final byte[] seed;
    private final SignerPublicKey publicKey;
    private volatile boolean destroyed;

    /** Takes ownership of {@code seed}, and erases it if the seed is not valid. */
    SignerPrivateKey(SignatureSuite suite, byte[] seed) {
        this.suite = suite;
        this.seed = seed;
        try {
            AsymmetricKeyParameter sk = SignatureOps.privateKey(suite, seed);
            this.publicKey = SignerPublicKey.of(suite, SignatureOps.publicKeyOf(sk));
        } catch (RuntimeException e) {
            Bytes.zero(seed);
            throw e;
        }
    }

    /** Recreates a signer key from its seed. */
    public static SignerPrivateKey fromSeed(SignatureSuite suite, byte[] seed) {
        return new SignerPrivateKey(suite, seed.clone());
    }

    /**
     * Reads a private JWK (spec sections 8.4 and 8.5) of a signature suite:
     * the seed must give the JWK's public key and key ID. Every failure is a
     * {@link PostFormatException} that does not say which check failed. The
     * caller should erase {@code json} afterwards.
     */
    public static SignerPrivateKey fromJwk(byte[] json) throws PostFormatException {
        return Jwk.read(json, SignerPrivateKey.class, Jwk.Expect.PRIVATE);
    }

    /** Generates a new signer key from the platform CSPRNG. */
    public static SignerPrivateKey generate(SignatureSuite suite) {
        byte[] seed = new byte[suite.privateKeyLength()];
        new SecureRandom().nextBytes(seed);
        try {
            return fromSeed(suite, seed);
        } finally {
            Bytes.zero(seed);
        }
    }

    public SignatureSuite suite() {
        return suite;
    }

    public SignerPublicKey publicKey() {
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

    /** A freshly expanded private key; the caller erases it. */
    AsymmetricKeyParameter parameter() {
        checkNotDestroyed();
        return SignatureOps.privateKey(suite, seed, publicKey);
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
        return "SignerPrivateKey[" + suite.registryName() + ", " + keyId().toHex() + "]";
    }
}
