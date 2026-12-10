// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

/** Private keys erase their copy of a seed they reject. */
class PrivateKeySeedTest {

    private static byte[] filled(int length) {
        byte[] b = new byte[length];
        Arrays.fill(b, (byte) 0x5a);
        return b;
    }

    @Test
    void aRecipientKeyErasesARejectedSeed() {
        for (WrapSuite suite : new WrapSuite[] {WrapSuite.MLKEM1024_P384_BASE, WrapSuite.MLKEM1024_BASE}) {
            byte[] owned = filled(suite.privateKeyLength() - 1);
            assertThrows(IllegalArgumentException.class, () -> new RecipientPrivateKey(suite, owned, new byte[0]));
            assertArrayEquals(new byte[owned.length], owned, suite.registryName());
        }
        byte[] psk = filled(WrapSuite.MLKEM1024_P384_PSK.privateKeyLength() + 1);
        assertThrows(IllegalArgumentException.class,
                () -> new RecipientPrivateKey(WrapSuite.MLKEM1024_P384_PSK, psk, new byte[] {1}));
        assertArrayEquals(new byte[psk.length], psk);
    }

    @Test
    void aSignerKeyErasesARejectedSeed() {
        byte[] owned = filled(SignatureSuite.ML_DSA_87.privateKeyLength() + 1);
        assertThrows(IllegalArgumentException.class, () -> new SignerPrivateKey(SignatureSuite.ML_DSA_87, owned));
        assertArrayEquals(new byte[owned.length], owned);
    }

    @Test
    void theCallersSeedIsLeftAlone() {
        byte[] seed = filled(SignatureSuite.ML_DSA_87.privateKeyLength() - 1);
        assertThrows(IllegalArgumentException.class, () -> SignerPrivateKey.fromSeed(SignatureSuite.ML_DSA_87, seed));
        assertArrayEquals(filled(seed.length), seed);
    }
}
