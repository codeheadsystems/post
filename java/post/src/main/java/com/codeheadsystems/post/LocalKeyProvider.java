// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/** An in-memory {@link KeyProvider}. Immutable once built. */
public final class LocalKeyProvider implements KeyProvider {

    private final Map<KeyId, RecipientPublicKey> recipientPublicKeys;
    private final Map<KeyId, RecipientPrivateKey> recipientPrivateKeys;
    private final Map<KeyId, PreSharedKey> preSharedKeys;
    private final Map<KeyId, SignerPrivateKey> signerPrivateKeys;
    private final Map<KeyId, SignerPublicKey> signerPublicKeys;

    private LocalKeyProvider(Builder b) {
        this.recipientPublicKeys = Map.copyOf(b.recipientPublicKeys);
        this.recipientPrivateKeys = Map.copyOf(b.recipientPrivateKeys);
        this.preSharedKeys = Map.copyOf(b.preSharedKeys);
        this.signerPrivateKeys = Map.copyOf(b.signerPrivateKeys);
        this.signerPublicKeys = Map.copyOf(b.signerPublicKeys);
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public Optional<RecipientPublicKey> recipientPublicKey(KeyId keyId) {
        return Optional.ofNullable(recipientPublicKeys.get(keyId));
    }

    @Override
    public Optional<RecipientPrivateKey> recipientPrivateKey(KeyId keyId) {
        return Optional.ofNullable(recipientPrivateKeys.get(keyId));
    }

    @Override
    public Optional<PreSharedKey> preSharedKey(KeyId keyId) {
        return Optional.ofNullable(preSharedKeys.get(keyId));
    }

    @Override
    public Optional<SignerPrivateKey> signerPrivateKey(KeyId keyId) {
        return Optional.ofNullable(signerPrivateKeys.get(keyId));
    }

    @Override
    public Optional<SignerPublicKey> signerPublicKey(KeyId keyId) {
        return Optional.ofNullable(signerPublicKeys.get(keyId));
    }

    /** Builds a {@link LocalKeyProvider}. */
    public static final class Builder {
        private final Map<KeyId, RecipientPublicKey> recipientPublicKeys = new HashMap<>();
        private final Map<KeyId, RecipientPrivateKey> recipientPrivateKeys = new HashMap<>();
        private final Map<KeyId, PreSharedKey> preSharedKeys = new HashMap<>();
        private final Map<KeyId, SignerPrivateKey> signerPrivateKeys = new HashMap<>();
        private final Map<KeyId, SignerPublicKey> signerPublicKeys = new HashMap<>();

        private Builder() {
        }

        /** Adds a recipient public key (for writing to it). */
        public Builder recipientPublicKey(RecipientPublicKey key) {
            recipientPublicKeys.put(key.keyId(), key);
            return this;
        }

        /** Adds a recipient private key, and its public key (for reading and writing). */
        public Builder recipientPrivateKey(RecipientPrivateKey key) {
            recipientPrivateKeys.put(key.keyId(), key);
            recipientPublicKeys.put(key.keyId(), key.publicKey());
            return this;
        }

        /** Adds the PSK for a PSK-suite recipient key ID. */
        public Builder preSharedKey(KeyId keyId, PreSharedKey psk) {
            preSharedKeys.put(keyId, psk);
            return this;
        }

        /** Adds a signer private key, and its public key. */
        public Builder signerPrivateKey(SignerPrivateKey key) {
            signerPrivateKeys.put(key.keyId(), key);
            signerPublicKeys.put(key.keyId(), key.publicKey());
            return this;
        }

        /** Adds a verification key. */
        public Builder signerPublicKey(SignerPublicKey key) {
            signerPublicKeys.put(key.keyId(), key);
            return this;
        }

        public LocalKeyProvider build() {
            return new LocalKeyProvider(this);
        }
    }
}
