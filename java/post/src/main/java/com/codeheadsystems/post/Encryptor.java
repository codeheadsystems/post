// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

package com.codeheadsystems.post;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Writes post objects (spec section 7.1). Immutable and thread-safe; each call
 * to {@link #encrypt(OutputStream)} creates a new object with a fresh DEK and
 * object ID.
 *
 * <pre>{@code
 * Encryptor enc = Encryptor.builder(keys).recipients(List.of(aliceKeyId)).build();
 * try (OutputStream out = enc.encrypt(Files.newOutputStream(path))) {
 *     out.write(plaintext);
 * }
 * }</pre>
 */
public final class Encryptor {

    private final KeyProvider keyProvider;
    private final List<KeyId> recipients;
    private final ContentSuite contentSuite;
    private final int chunkSizeExp;
    private final KeyId signer;
    private final RandomSource random;
    private final boolean allowTestOnly;
    private final List<Extension> extensions;

    private Encryptor(Builder b) {
        this.keyProvider = b.keyProvider;
        this.recipients = Writing.checkRecipientIds(b.recipients);
        this.contentSuite = b.contentSuite;
        this.chunkSizeExp = b.chunkSizeExp == null ? contentSuite.chunkSizeExpDefault() : b.chunkSizeExp;
        this.signer = b.signer;
        this.random = b.random;
        this.allowTestOnly = b.allowTestOnly;
        this.extensions = List.copyOf(b.extensions);
        Writing.checkWritable(contentSuite.id(), contentSuite.state(), contentSuite.isTestOnly(), allowTestOnly,
                contentSuite.registryName());
        if (chunkSizeExp < contentSuite.chunkSizeExpMin() || chunkSizeExp > contentSuite.chunkSizeExpMax()) {
            throw new IllegalArgumentException("chunk size exponent must be "
                    + contentSuite.chunkSizeExpMin() + " to " + contentSuite.chunkSizeExpMax());
        }
    }

    public static Builder builder(KeyProvider keyProvider) {
        return new Builder(keyProvider);
    }

    /**
     * Writes the header to {@code sink} and returns a stream for the plaintext.
     * Closing the returned stream writes the final chunk and any signature, and
     * closes {@code sink}.
     */
    public OutputStream encrypt(OutputStream sink) throws IOException {
        Objects.requireNonNull(sink, "sink");
        List<Writing.Recipient> resolved = Writing.resolveRecipients(keyProvider, recipients, allowTestOnly);
        SignerPrivateKey signerKey = signer == null ? null : Writing.resolveSigner(keyProvider, signer, allowTestOnly);

        byte[] objectId = new byte[Wire.OBJECT_ID_LENGTH];
        random.nextBytes(objectId);
        byte[] dek = new byte[contentSuite.dekLength()];
        random.nextBytes(dek);
        byte[] headerKey = null;
        byte[] bodyKey = null;
        try {
            byte[] objectContextHash = KeySchedule.objectContextHash(
                    KeySchedule.objectContext(contentSuite.id(), objectId, chunkSizeExp));
            byte[] info = KeySchedule.stanzaInfo(objectContextHash);
            List<Stanza> stanzas = Writing.sealStanzas(resolved, dek, info, random);

            byte[] macInput = HeaderCodec.macInput(
                    HeaderCodec.preamble(Wire.FORMAT_MAJOR_V0),
                    HeaderCodec.contentHeader(contentSuite.id(), objectId, chunkSizeExp, extensions),
                    stanzas,
                    signerKey == null ? 0 : signerKey.suite().id(),
                    signerKey == null ? null : signerKey.keyId());
            headerKey = KeySchedule.headerKey(dek, objectId, Wire.FORMAT_MAJOR_V0, contentSuite.headerMacLength());
            byte[] header = Bytes.concat(macInput,
                    KeySchedule.headerMac(headerKey, macInput, 0, macInput.length));
            if (header.length > Wire.MAX_HEADER_LENGTH) {
                throw new IllegalArgumentException("header exceeds the size limit");
            }
            bodyKey = KeySchedule.bodyKey(dek, objectId, contentSuite.id(), contentSuite.bodyKeyLength());
            ChunkCipher cipher = new ChunkCipher(bodyKey, objectContextHash, contentSuite.tagLength());

            sink.write(header);
            return new EncryptingOutputStream(sink, cipher, 1 << chunkSizeExp, contentSuite.maxChunks(),
                    signerKey,
                    signerKey == null ? null : Wire.signatureContext(Wire.FORMAT_MAJOR_V0),
                    signerKey == null ? null : KeySchedule.sha384(header),
                    random.secureRandom());
        } finally {
            Bytes.zero(dek);
            Bytes.zero(headerKey);
            Bytes.zero(bodyKey);
        }
    }

    /** Encrypts a whole plaintext in memory. */
    public byte[] encrypt(byte[] plaintext) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(plaintext.length + 8192);
        try (OutputStream s = encrypt(out)) {
            s.write(plaintext);
        }
        return out.toByteArray();
    }

    /** Builds an {@link Encryptor}. */
    public static final class Builder {
        private final KeyProvider keyProvider;
        private Collection<KeyId> recipients = List.of();
        private ContentSuite contentSuite = ContentSuite.AES_256_GCM_STREAM;
        private Integer chunkSizeExp;
        private KeyId signer;
        private RandomSource random = SystemRandomSource.INSTANCE;
        private boolean allowTestOnly;
        private List<Extension> extensions = List.of();

        private Builder(KeyProvider keyProvider) {
            this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        }

        /** The recipients' key IDs (1 to 64), resolved through the key provider at each encryption. */
        public Builder recipients(Collection<KeyId> keyIds) {
            this.recipients = List.copyOf(keyIds);
            return this;
        }

        public Builder contentSuite(ContentSuite suite) {
            this.contentSuite = Objects.requireNonNull(suite);
            return this;
        }

        /** Chunk size as a power of two (12 to 20; default 16, i.e. 64 KiB). */
        public Builder chunkSizeExp(int exp) {
            this.chunkSizeExp = exp;
            return this;
        }

        /** Sign every object with this signer key ID (optional). */
        public Builder signer(KeyId keyId) {
            this.signer = keyId;
            return this;
        }

        /** Test hook (ADR 0023): deterministic randomness. Package-private; never public. */
        Builder randomSource(RandomSource source) {
            this.random = Objects.requireNonNull(source);
            return this;
        }

        /** Test hook (ADR 0027): allow test-only and experimental suites. Package-private; never public. */
        Builder allowTestOnlySuites(boolean allow) {
            this.allowTestOnly = allow;
            return this;
        }

        /** Test hook: raw extensions, written in the order given and not validated. */
        Builder extensions(List<Extension> raw) {
            this.extensions = List.copyOf(raw);
            return this;
        }

        public Encryptor build() {
            return new Encryptor(this);
        }
    }
}
