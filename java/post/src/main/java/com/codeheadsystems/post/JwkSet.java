// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.ArrayList;
import java.util.List;

/**
 * The keys of a JWK Set (RFC 7517 section 5) as spec sections 8.4 and 8.5
 * map them. Reading is strict: one bad JWK rejects the whole set, as does a
 * key ID that appears twice. The one exception is a JWK whose {@code alg}
 * names a wrap suite this library does not know ({@code post-W-0x} and four
 * lower-case hex digits): if the rules that do not depend on the suite hold,
 * it is skipped (ADR 0053). Every failure is a {@link PostFormatException}
 * that does not say which check failed.
 *
 * <p>The caller owns the input bytes and should erase them after reading a
 * set that holds private keys; the private keys read from it should be
 * destroyed when no longer needed.
 */
public final class JwkSet {

    private final List<RecipientPublicKey> recipientPublicKeys = new ArrayList<>();
    private final List<RecipientPrivateKey> recipientPrivateKeys = new ArrayList<>();
    private final List<SignerPublicKey> signerPublicKeys = new ArrayList<>();
    private final List<SignerPrivateKey> signerPrivateKeys = new ArrayList<>();

    private JwkSet(List<Object> keys) {
        for (Object key : keys) {
            switch (key) {
                case RecipientPublicKey k -> recipientPublicKeys.add(k);
                case RecipientPrivateKey k -> recipientPrivateKeys.add(k);
                case SignerPublicKey k -> signerPublicKeys.add(k);
                case SignerPrivateKey k -> signerPrivateKeys.add(k);
                default -> throw new IllegalStateException("not a key");
            }
        }
    }

    /** Reads a JWK Set (UTF-8 JSON) whose JWKs may be public or private. */
    public static JwkSet parse(byte[] json) throws PostFormatException {
        return new JwkSet(Jwk.readSet(json, Jwk.Expect.EITHER));
    }

    /**
     * Reads a JWK Set (UTF-8 JSON) of public keys only, such as one fetched
     * from a JWKS server: a JWK with a {@code priv} member rejects the set.
     */
    public static JwkSet parsePublic(byte[] json) throws PostFormatException {
        return new JwkSet(Jwk.readSet(json, Jwk.Expect.PUBLIC));
    }

    /** The recipient keys of JWKs without a private key, in set order. */
    public List<RecipientPublicKey> recipientPublicKeys() {
        return List.copyOf(recipientPublicKeys);
    }

    /** The recipient keys of JWKs with a private key, in set order. */
    public List<RecipientPrivateKey> recipientPrivateKeys() {
        return List.copyOf(recipientPrivateKeys);
    }

    /** The signer keys of JWKs without a private key, in set order. */
    public List<SignerPublicKey> signerPublicKeys() {
        return List.copyOf(signerPublicKeys);
    }

    /** The signer keys of JWKs with a private key, in set order. */
    public List<SignerPrivateKey> signerPrivateKeys() {
        return List.copyOf(signerPrivateKeys);
    }

    /** Adds every key of the set to a local key provider. */
    public LocalKeyProvider.Builder addTo(LocalKeyProvider.Builder builder) {
        recipientPublicKeys.forEach(builder::recipientPublicKey);
        recipientPrivateKeys.forEach(builder::recipientPrivateKey);
        signerPublicKeys.forEach(builder::signerPublicKey);
        signerPrivateKeys.forEach(builder::signerPrivateKey);
        return builder;
    }
}
