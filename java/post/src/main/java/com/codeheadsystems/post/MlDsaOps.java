// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.security.SecureRandom;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

/** Pure ML-DSA-87 with a context string (FIPS 204), on Bouncy Castle 1.87 (ADR 0010, ADR 0022). */
final class MlDsaOps {

    private MlDsaOps() {
    }

    private static MLDSAParameters parameters(SignatureSuite suite) {
        if (suite != SignatureSuite.ML_DSA_87) {
            throw new IllegalArgumentException("unsupported signature suite " + suite);
        }
        return MLDSAParameters.ml_dsa_87;
    }

    /** Expands a 32-byte seed into a private key. */
    static MLDSAPrivateKeyParameters privateKey(SignatureSuite suite, byte[] seed) {
        if (seed.length != suite.privateKeyLength()) {
            throw new IllegalArgumentException("signer seed has the wrong length");
        }
        return new MLDSAPrivateKeyParameters(parameters(suite), seed);
    }

    /** Validates and decodes a public key; throws IllegalArgumentException if invalid. */
    static MLDSAPublicKeyParameters publicKey(SignatureSuite suite, byte[] encoded) {
        if (encoded.length != suite.publicKeyLength()) {
            throw new IllegalArgumentException("signer public key has the wrong length");
        }
        try {
            return new MLDSAPublicKeyParameters(parameters(suite), encoded);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("invalid signer public key");
        }
    }

    /** Hedged signing: fresh randomness from {@code random}. */
    static byte[] sign(MLDSAPrivateKeyParameters key, byte[] context, byte[] message, SecureRandom random) {
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, new ParametersWithContext(new ParametersWithRandom(key, random), context));
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (Exception e) {
            throw new IllegalStateException("ML-DSA signing failed", e);
        }
    }

    /** Returns true only if the signature verifies. */
    static boolean verify(MLDSAPublicKeyParameters key, byte[] context, byte[] message, byte[] signature) {
        try {
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new ParametersWithContext(key, context));
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
