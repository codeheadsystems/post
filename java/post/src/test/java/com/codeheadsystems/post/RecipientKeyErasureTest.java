// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import javax.security.auth.Destroyable;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * A recipient's seed is expanded into a Bouncy Castle key pair to compute the
 * public key and to open each stanza. The expanded private key must not stay in
 * memory where Bouncy Castle can erase it (spec section 6.8).
 */
class RecipientKeyErasureTest {

    private static final WrapSuite ML_KEM = WrapSuite.MLKEM1024_BASE;

    private static byte[] seed() {
        byte[] seed = new byte[ML_KEM.privateKeyLength()];
        Arrays.fill(seed, (byte) 7);
        return seed;
    }

    private static boolean erased(AsymmetricCipherKeyPair pair) {
        return ((Destroyable) pair.getPrivate()).isDestroyed();
    }

    @Test
    void takingThePublicKeyErasesThePrivateKey() {
        byte[] seed = seed();
        AsymmetricCipherKeyPair pair = HpkeOps.keyPair(ML_KEM, seed);
        assertFalse(erased(pair));
        byte[] publicKey = HpkeOps.serializePublicKey(ML_KEM, pair);
        assertTrue(erased(pair), "the expanded private key was not erased");
        assertArrayEquals(seed(), seed, "the caller's seed must survive");
        assertArrayEquals(RecipientPrivateKey.fromSeed(ML_KEM, seed).publicKey().encoded(), publicKey);
    }

    @Test
    void openingAStanzaErasesThePrivateKey() throws Exception {
        RecipientPrivateKey key = RecipientPrivateKey.fromSeed(ML_KEM, seed());
        byte[] info = {1};
        byte[] aad = {2};
        byte[] dek = new byte[32];
        HpkeOps.Sealed sealed = HpkeOps.seal(ML_KEM, key.publicKey().parameter(), info, aad, dek, null, null,
                SystemRandomSource.INSTANCE);

        AsymmetricCipherKeyPair good = key.keyPair();
        assertArrayEquals(dek, HpkeOps.open(ML_KEM, good, sealed.enc(), info, aad, sealed.sealedDek(), null, null));
        assertTrue(erased(good), "not erased after success");

        AsymmetricCipherKeyPair bad = key.keyPair();
        assertThrows(Fail.class,
                () -> HpkeOps.open(ML_KEM, bad, sealed.enc(), info, info, sealed.sealedDek(), null, null));
        assertTrue(erased(bad), "not erased after failure");
    }

    @Test
    void aKeyOpensMoreThanOneObject() throws Exception {
        RecipientPrivateKey key = RecipientPrivateKey.fromSeed(ML_KEM, seed());
        LocalKeyProvider keys = LocalKeyProvider.builder().recipientPrivateKey(key).build();
        byte[] object = Encryptor.builder(keys).recipients(List.of(key.keyId())).build().encrypt(new byte[] {3});
        for (int i = 0; i < 2; i++) {
            assertArrayEquals(new byte[] {3}, Decryptor.builder(keys).build().decrypt(object));
        }
    }

    /**
     * Bouncy Castle 1.87 cannot erase the private key of its hybrid KEMs. When
     * this fails after an upgrade, the hybrid keys are erased too: drop the
     * limitation from SECURITY.md and test every suite above.
     */
    @ParameterizedTest
    @EnumSource(WrapSuite.class)
    void onlyTheHybridKeysCannotBeErased(WrapSuite suite) {
        AsymmetricCipherKeyPair pair = HpkeOps.keyPair(suite, new byte[suite.privateKeyLength()]);
        assertEquals(suite == ML_KEM, pair.getPrivate() instanceof Destroyable);
    }
}
