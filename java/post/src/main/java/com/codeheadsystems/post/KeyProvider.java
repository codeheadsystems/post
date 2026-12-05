// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.Optional;

/**
 * Supplies keys by key ID (spec section 9). Writers ask for recipient public
 * keys, PSKs and signing keys; readers ask for recipient private keys, PSKs
 * and verification keys. Every method may return empty. {@link LocalKeyProvider}
 * holds keys in memory; a KMS or HSM adapter can implement the same interface.
 */
public interface KeyProvider {

    /** The public key of a recipient, for writers. */
    default Optional<RecipientPublicKey> recipientPublicKey(KeyId keyId) {
        return Optional.empty();
    }

    /** A local private key, for readers; the library unwraps the stanza with it. */
    default Optional<RecipientPrivateKey> recipientPrivateKey(KeyId keyId) {
        return Optional.empty();
    }

    /** The PSK for a PSK-suite recipient key ID, for writers and readers. */
    default Optional<PreSharedKey> preSharedKey(KeyId keyId) {
        return Optional.empty();
    }

    /** A signing key, for writers that sign. */
    default Optional<SignerPrivateKey> signerPrivateKey(KeyId keyId) {
        return Optional.empty();
    }

    /** A verification key, for readers. */
    default Optional<SignerPublicKey> signerPublicKey(KeyId keyId) {
        return Optional.empty();
    }
}
