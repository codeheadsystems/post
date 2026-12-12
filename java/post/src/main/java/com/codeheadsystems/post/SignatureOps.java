// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

/**
 * The signature suites on Bouncy Castle 1.87 (ADR 0022): pure ML-DSA-87 with
 * a context string (FIPS 204, ADR 0010) and pure SLH-DSA-SHAKE-256s with a
 * context string (FIPS 205, ADR 0059). Both sign the same message with the
 * same context (spec section 6.7).
 */
final class SignatureOps {

    /** FIPS 205's n for SLH-DSA-SHAKE-256s: each of SK.seed, SK.prf and PK.seed is n bytes. */
    private static final int SLH_N = 32;

    private SignatureOps() {
    }

    /** Expands a private key seed (spec section 8.1) into a private key. */
    static AsymmetricKeyParameter privateKey(SignatureSuite suite, byte[] seed) {
        if (seed.length != suite.privateKeyLength()) {
            throw new IllegalArgumentException("signer seed has the wrong length");
        }
        return switch (suite) {
            // Bouncy Castle keeps the array it is given and erases it on destroy(): give it a copy.
            case ML_DSA_87 -> new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_87, seed.clone());
            case SLH_DSA_SHAKE_256S -> slhKeyPair(seed).getPrivate();
        };
    }

    /** The encoded public key of a private key from {@link #privateKey}. */
    static byte[] publicKeyOf(AsymmetricKeyParameter privateKey) {
        return switch (privateKey) {
            case MLDSAPrivateKeyParameters k -> k.getPublicKeyParameters().getEncoded();
            case SLHDSAPrivateKeyParameters k -> k.getEncodedPublicKey();
            default -> throw new IllegalArgumentException("not a signer private key");
        };
    }

    /** Validates and decodes a public key; throws IllegalArgumentException if invalid. */
    static AsymmetricKeyParameter publicKey(SignatureSuite suite, byte[] encoded) {
        if (encoded.length != suite.publicKeyLength()) {
            throw new IllegalArgumentException("signer public key has the wrong length");
        }
        try {
            return switch (suite) {
                case ML_DSA_87 -> new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, encoded);
                case SLH_DSA_SHAKE_256S -> new SLHDSAPublicKeyParameters(SLHDSAParameters.shake_256s, encoded);
            };
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("invalid signer public key");
        }
    }

    /**
     * Hedged signing: fresh randomness from {@code random} (32 bytes for both
     * suites: ML-DSA's {@code rnd}, SLH-DSA's {@code opt_rand}). The expanded
     * private key is erased afterwards where Bouncy Castle allows.
     */
    static byte[] sign(SignerPrivateKey key, byte[] context, byte[] message, SecureRandom random) {
        AsymmetricKeyParameter sk = key.parameter();
        try {
            CipherParameters params = new ParametersWithContext(new ParametersWithRandom(sk, random), context);
            return switch (key.suite()) {
                case ML_DSA_87 -> {
                    MLDSASigner signer = new MLDSASigner();
                    signer.init(true, params);
                    signer.update(message, 0, message.length);
                    yield signer.generateSignature();
                }
                case SLH_DSA_SHAKE_256S -> {
                    SLHDSASigner signer = new SLHDSASigner();
                    signer.init(true, params);
                    yield signer.generateSignature(message);
                }
            };
        } catch (Exception e) {
            throw new IllegalStateException(key.suite().registryName() + " signing failed", e);
        } finally {
            erase(sk);
        }
    }

    /** Returns true only if the signature verifies. */
    static boolean verify(SignerPublicKey key, byte[] context, byte[] message, byte[] signature) {
        return verify(key.parameter(), context, message, signature);
    }

    /** Returns true only if the signature verifies under {@code key} (an ML-DSA or SLH-DSA public key). */
    static boolean verify(AsymmetricKeyParameter key, byte[] context, byte[] message, byte[] signature) {
        try {
            CipherParameters params = new ParametersWithContext(key, context);
            return switch (key) {
                case MLDSAPublicKeyParameters k -> {
                    MLDSASigner verifier = new MLDSASigner();
                    verifier.init(false, params);
                    verifier.update(message, 0, message.length);
                    yield verifier.verifySignature(signature);
                }
                case SLHDSAPublicKeyParameters k -> {
                    SLHDSASigner verifier = new SLHDSASigner();
                    verifier.init(false, params);
                    yield verifier.verifySignature(message, signature);
                }
                default -> false;
            };
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** FIPS 205 Algorithm 18 from the 96-byte seed SK.seed || SK.prf || PK.seed (ADR 0059). */
    private static AsymmetricCipherKeyPair slhKeyPair(byte[] seed) {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        // The generator's random source is not used by internalGenerateKeyPair.
        generator.init(new SLHDSAKeyGenerationParameters(NO_RANDOM, SLHDSAParameters.shake_256s));
        byte[] skSeed = java.util.Arrays.copyOfRange(seed, 0, SLH_N);
        byte[] skPrf = java.util.Arrays.copyOfRange(seed, SLH_N, 2 * SLH_N);
        byte[] pkSeed = java.util.Arrays.copyOfRange(seed, 2 * SLH_N, 3 * SLH_N);
        try {
            return generator.internalGenerateKeyPair(skSeed, skPrf, pkSeed);
        } finally {
            Bytes.zero(skSeed);
            Bytes.zero(skPrf);
        }
    }

    private static void erase(CipherParameters key) {
        if (key instanceof Destroyable d) {
            try {
                d.destroy();
            } catch (DestroyFailedException e) {
                // best effort (spec section 6.8)
            }
        }
    }

    /** A random source that refuses to be used: key derivation from a seed must not draw randomness. */
    private static final SecureRandom NO_RANDOM = new SecureRandom() {
        @Override
        public void nextBytes(byte[] bytes) {
            throw new IllegalStateException("SLH-DSA key derivation drew randomness");
        }
    };
}
