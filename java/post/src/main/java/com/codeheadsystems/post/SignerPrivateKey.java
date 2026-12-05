// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;

/** A signer's private key: the 32-byte ML-DSA seed. Destroy it when done. */
public final class SignerPrivateKey implements Destroyable {

    private final SignatureSuite suite;
    private final byte[] seed;
    private final SignerPublicKey publicKey;
    private volatile boolean destroyed;

    private SignerPrivateKey(SignatureSuite suite, byte[] seed) {
        this.suite = suite;
        this.seed = seed.clone();
        MLDSAPrivateKeyParameters sk = MlDsaOps.privateKey(suite, this.seed);
        this.publicKey = SignerPublicKey.of(suite, sk.getPublicKeyParameters().getEncoded());
    }

    /** Recreates a signer key from its seed. */
    public static SignerPrivateKey fromSeed(SignatureSuite suite, byte[] seed) {
        return new SignerPrivateKey(suite, seed);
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

    MLDSAPrivateKeyParameters parameter() {
        checkNotDestroyed();
        return MlDsaOps.privateKey(suite, seed);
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
