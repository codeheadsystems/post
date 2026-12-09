// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;

/** A signer's verification key: the raw ML-DSA public key and its key ID. */
public final class SignerPublicKey {

    private final SignatureSuite suite;
    private final byte[] encoded;
    private final KeyId keyId;
    private final MLDSAPublicKeyParameters parameter;

    private SignerPublicKey(SignatureSuite suite, byte[] encoded) {
        this.suite = suite;
        this.encoded = encoded.clone();
        this.parameter = MlDsaOps.publicKey(suite, this.encoded);
        this.keyId = KeySchedule.keyId(Wire.KEY_ID_KIND_SIGNER, suite.id(), this.encoded, new byte[0]);
    }

    /** Wraps and validates a raw public key. */
    public static SignerPublicKey of(SignatureSuite suite, byte[] encoded) {
        return new SignerPublicKey(suite, encoded);
    }

    /**
     * Reads a public JWK (spec sections 8.4 and 8.5) of a signature suite. A
     * JWK with a {@code priv} member is rejected. Every failure is a
     * {@link PostFormatException} that does not say which check failed.
     */
    public static SignerPublicKey fromJwk(byte[] json) throws PostFormatException {
        return Jwk.read(json, SignerPublicKey.class, Jwk.Expect.PUBLIC);
    }

    public SignatureSuite suite() {
        return suite;
    }

    /** A copy of the raw public key. */
    public byte[] encoded() {
        return encoded.clone();
    }

    public KeyId keyId() {
        return keyId;
    }

    MLDSAPublicKeyParameters parameter() {
        return parameter;
    }

    @Override
    public String toString() {
        return "SignerPublicKey[" + suite.registryName() + ", " + keyId.toHex() + "]";
    }
}
