// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Making a signer key expands its seed into a Bouncy Castle private key, only
 * to compute the public key. That private key must not stay in memory
 * (spec section 6.8).
 */
class SignerKeyErasureTest {

    private static byte[] seed(SignatureSuite suite) {
        byte[] seed = new byte[suite.privateKeyLength()];
        Arrays.fill(seed, (byte) 7);
        return seed;
    }

    @ParameterizedTest
    @EnumSource(SignatureSuite.class)
    void takingThePublicKeyErasesThePrivateKey(SignatureSuite suite) {
        byte[] seed = seed(suite);
        AsymmetricKeyParameter sk = SignatureOps.privateKey(suite, seed);
        assertFalse(((Destroyable) sk).isDestroyed());

        byte[] publicKey = SignatureOps.publicKeyOf(sk);

        assertTrue(((Destroyable) sk).isDestroyed(), "the expanded private key was not erased");
        assertArrayEquals(seed(suite), seed, "the caller's seed must survive");
        assertArrayEquals(SignerPrivateKey.fromSeed(suite, seed).publicKey().encoded(), publicKey);
    }

    @ParameterizedTest
    @EnumSource(SignatureSuite.class)
    void aNewSignerKeyStillSigns(SignatureSuite suite) {
        SignerPrivateKey key = SignerPrivateKey.fromSeed(suite, seed(suite));
        byte[] message = "message".getBytes(StandardCharsets.UTF_8);
        byte[] context = Wire.signatureContext(0);
        byte[] signature = SignatureOps.sign(key, context, message, new SecureRandom());
        assertTrue(SignatureOps.verify(key.publicKey(), context, message, signature));
        assertArrayEquals(seed(suite), key.seed());
    }
}
