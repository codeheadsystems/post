// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

/**
 * HPKE stanza sealing and opening on Bouncy Castle 1.87 (ADR 0022). Only the
 * randomized setup entry points are used, so known-answer tests run the
 * production code path (ADR 0023).
 */
final class HpkeOps {

    /** A sealed stanza body. */
    record Sealed(byte[] enc, byte[] sealedDek) {
    }

    private HpkeOps() {
    }

    private static HPKE hpke(WrapSuite suite) {
        byte mode = suite.usesPsk() ? HPKE.mode_psk : HPKE.mode_base;
        return new HPKE(mode, (short) suite.hpkeKem(), (short) suite.hpkeKdf(), (short) suite.hpkeAead());
    }

    /** Validates and decodes a recipient public key; throws IllegalArgumentException if invalid. */
    static AsymmetricKeyParameter publicKey(WrapSuite suite, byte[] encoded) {
        if (encoded.length != suite.publicKeyLength()) {
            throw new IllegalArgumentException("public key has the wrong length for " + suite.registryName());
        }
        try {
            return hpke(suite).deserializePublicKey(encoded);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("invalid public key for " + suite.registryName());
        }
    }

    /** Expands a private key seed into a key pair; throws IllegalArgumentException if invalid. */
    static AsymmetricCipherKeyPair keyPair(WrapSuite suite, byte[] seed) {
        if (seed.length != suite.privateKeyLength()) {
            throw new IllegalArgumentException("private key seed has the wrong length for " + suite.registryName());
        }
        try {
            return hpke(suite).deserializePrivateKey(seed, null);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("invalid private key for " + suite.registryName());
        }
    }

    /**
     * The serialized public key of a key pair from {@link #keyPair}. Erases the
     * private key, as {@link #open} does.
     */
    static byte[] serializePublicKey(WrapSuite suite, AsymmetricCipherKeyPair keyPair) {
        try {
            return hpke(suite).serializePublicKey(keyPair.getPublic());
        } finally {
            SignatureOps.erase(keyPair.getPrivate());
        }
    }

    /** Seals the DEK to one recipient. Writer-side failures are programming errors. */
    static Sealed seal(WrapSuite suite, AsymmetricKeyParameter publicKey, byte[] info, byte[] aad, byte[] dek,
            byte[] psk, byte[] pskId, RandomSource random) {
        HPKE hpke = hpke(suite);
        HPKEContextWithEncapsulation ctx = random.encapsulate(suite, () -> suite.usesPsk()
                ? hpke.SetupPSKS(publicKey, info, psk, pskId)
                : hpke.setupBaseS(publicKey, info));
        try {
            byte[] sealed = ctx.seal(aad, dek);
            return new Sealed(ctx.getEncapsulation(), sealed);
        } catch (Exception e) {
            throw new IllegalStateException("HPKE seal failed", e);
        }
    }

    /**
     * Opens a stanza. Returns the plaintext, or throws {@link Fail#authentication()}
     * for any failure (bad enc, wrong key, wrong PSK, wrong info or aad, bad tag).
     * Erases the private key of {@code keyPair} in every case, so use each
     * expanded key pair once. Bouncy Castle 1.87 can erase an ML-KEM key
     * (W-0x0003), but offers no way to erase a hybrid key (W-0x0001, W-0x0002,
     * W-0x8001): that stays in memory until garbage collected.
     */
    static byte[] open(WrapSuite suite, AsymmetricCipherKeyPair keyPair, byte[] enc, byte[] info, byte[] aad,
            byte[] sealedDek, byte[] psk, byte[] pskId) {
        try {
            HPKE hpke = hpke(suite);
            HPKEContext ctx = suite.usesPsk()
                    ? hpke.setupPSKR(enc, keyPair, info, psk, pskId)
                    : hpke.setupBaseR(enc, keyPair, info);
            return ctx.open(aad, sealedDek);
        } catch (Exception e) {
            throw Fail.authentication();
        } finally {
            SignatureOps.erase(keyPair.getPrivate());
        }
    }
}
