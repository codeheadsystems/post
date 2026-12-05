// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

/**
 * Guards the provider pin (ADR 0022): the build must run against exactly the
 * Bouncy Castle release whose HPKE and ML-DSA code was checked against the
 * upstream vectors in the Phase 0 survey.
 */
class ProviderPinTest {

    @Test
    void bouncyCastleIsThePinnedRelease() {
        assertEquals("BouncyCastle Security Provider v1.87", new BouncyCastleProvider().getInfo());
    }

    @Test
    void hpkeKemIdentifiersMatchDraftIetfHpkePq05() {
        assertEquals((short) 0x0051, HPKE.kem_MLKEM1024_P384);
        assertEquals((short) 0x0042, HPKE.kem_ML_KEM_1024);
        assertEquals((short) 0x0050, HPKE.kem_MLKEM768_P256);
        assertEquals((short) 0x0002, HPKE.kdf_HKDF_SHA384);
        assertEquals((short) 0x0002, HPKE.aead_AES_GCM256);
    }
}
