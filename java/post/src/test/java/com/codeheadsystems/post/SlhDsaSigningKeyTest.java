// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.Test;

/**
 * An SLH-DSA signer key builds its signing key from the seed and the PK.root
 * it already holds (ADR 0061). The result must be the key that FIPS 205
 * derives from the seed.
 */
class SlhDsaSigningKeyTest {

    private static final SignatureSuite SUITE = SignatureSuite.SLH_DSA_SHAKE_256S;

    private static byte[] seed() {
        byte[] seed = new byte[SUITE.privateKeyLength()];
        for (int i = 0; i < seed.length; i++) {
            seed[i] = (byte) (i + 1);
        }
        return seed;
    }

    private static SecureRandom fixed() {
        return new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                Arrays.fill(bytes, (byte) 0x42);
            }
        };
    }

    private static SLHDSAPrivateKeyParameters derived(byte[] seed) {
        return (SLHDSAPrivateKeyParameters) SignatureOps.privateKey(SUITE, seed);
    }

    private static SLHDSAPrivateKeyParameters rebuilt(SignerPrivateKey key) {
        return (SLHDSAPrivateKeyParameters) key.parameter();
    }

    @Test
    void theRebuiltKeySignsLikeTheDerivedOne() {
        byte[] context = Wire.signatureContext(0);
        byte[] message = "message".getBytes(StandardCharsets.UTF_8);
        SignerPrivateKey key = SignerPrivateKey.fromSeed(SUITE, seed());

        SLHDSASigner reference = new SLHDSASigner();
        reference.init(true, new ParametersWithContext(new ParametersWithRandom(derived(seed()), fixed()), context));
        byte[] expected = reference.generateSignature(message);

        assertArrayEquals(expected, SignatureOps.sign(key, context, message, fixed()));
        assertTrue(SignatureOps.verify(key.publicKey(), context, message, expected));
    }

    @Test
    void everyWayToMakeAKeyGivesTheDerivedKey() throws Exception {
        SignerPrivateKey fromSeed = SignerPrivateKey.fromSeed(SUITE, seed());
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        String jwk = "{\"kty\":\"AKP\",\"alg\":\"SLH-DSA-SHAKE-256s\",\"use\":\"sig\",\"pub\":\""
                + b64.encodeToString(fromSeed.publicKey().encoded()) + "\",\"kid\":\""
                + b64.encodeToString(fromSeed.keyId().raw()) + "\",\"priv\":\"" + b64.encodeToString(seed()) + "\"}";
        SignerPrivateKey[] keys = {fromSeed, SignerPrivateKey.fromJwk(jwk.getBytes(StandardCharsets.UTF_8)),
                SignerPrivateKey.generate(SUITE)};
        for (SignerPrivateKey key : keys) {
            assertArrayEquals(derived(key.seed()).getEncoded(), rebuilt(key).getEncoded());
        }
    }

    @Test
    void destroyingASigningKeyLeavesTheSignerKeyUsable() {
        SignerPrivateKey key = SignerPrivateKey.fromSeed(SUITE, seed());
        SLHDSAPrivateKeyParameters first = rebuilt(key);
        byte[] encoded = first.getEncoded();
        first.destroy();
        assertThrows(IllegalStateException.class, first::getSeed);
        assertArrayEquals(seed(), key.seed());
        assertArrayEquals(encoded, rebuilt(key).getEncoded());

        key.destroy();
        assertThrows(IllegalStateException.class, key::parameter);
    }
}
