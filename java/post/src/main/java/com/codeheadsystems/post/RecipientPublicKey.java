// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import org.bouncycastle.crypto.params.AsymmetricKeyParameter;

/**
 * A recipient public key for one wrap suite: the raw HPKE encoding (ADR 0013)
 * and, for PSK suites, the PSK identifier (ADR 0028). Its key ID is computed
 * from both.
 */
public final class RecipientPublicKey {

    private static final byte[] NO_PSK = new byte[0];

    private final WrapSuite suite;
    private final byte[] encoded;
    private final byte[] pskIdentifier;
    private final KeyId keyId;
    private final AsymmetricKeyParameter parameter;

    private RecipientPublicKey(WrapSuite suite, byte[] encoded, byte[] pskIdentifier) {
        this.suite = suite;
        this.encoded = encoded.clone();
        this.pskIdentifier = pskIdentifier.clone();
        this.parameter = HpkeOps.publicKey(suite, this.encoded);
        this.keyId = KeySchedule.keyId(Wire.KEY_ID_KIND_RECIPIENT, suite.id(), this.encoded, this.pskIdentifier);
    }

    /** A public key for a base-mode wrap suite. */
    public static RecipientPublicKey of(WrapSuite suite, byte[] encoded) {
        if (suite.usesPsk()) {
            throw new IllegalArgumentException(suite.registryName() + " needs a PSK identifier");
        }
        return new RecipientPublicKey(suite, encoded, NO_PSK);
    }

    /** A public key for a PSK wrap suite, with the identifier of the PSK provisioned for it (1 to 255 bytes). */
    public static RecipientPublicKey ofPsk(WrapSuite suite, byte[] encoded, byte[] pskIdentifier) {
        if (!suite.usesPsk()) {
            throw new IllegalArgumentException(suite.registryName() + " does not use a PSK");
        }
        checkPskIdentifier(pskIdentifier);
        return new RecipientPublicKey(suite, encoded, pskIdentifier);
    }

    /**
     * Reads a public JWK (spec sections 8.4 and 8.5) of a wrap suite. A JWK
     * with a {@code priv} member is rejected. Every failure is a
     * {@link PostFormatException} that does not say which check failed.
     */
    public static RecipientPublicKey fromJwk(byte[] json) throws PostFormatException {
        return Jwk.read(json, RecipientPublicKey.class, Jwk.Expect.PUBLIC);
    }

    static void checkPskIdentifier(byte[] pskIdentifier) {
        if (pskIdentifier == null || pskIdentifier.length < 1 || pskIdentifier.length > Wire.MAX_PSK_IDENTIFIER_LENGTH) {
            throw new IllegalArgumentException("a PSK identifier is 1 to 255 bytes");
        }
    }

    public WrapSuite suite() {
        return suite;
    }

    /** A copy of the raw public key. */
    public byte[] encoded() {
        return encoded.clone();
    }

    /** A copy of the PSK identifier; empty for base-mode suites. */
    public byte[] pskIdentifier() {
        return pskIdentifier.clone();
    }

    public KeyId keyId() {
        return keyId;
    }

    AsymmetricKeyParameter parameter() {
        return parameter;
    }

    @Override
    public String toString() {
        return "RecipientPublicKey[" + suite.registryName() + ", " + keyId.toHex() + "]";
    }
}
